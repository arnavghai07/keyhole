package exec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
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

func (p *fakePrompter) Confirm(req PromptRequest) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prompts = append(p.prompts, req.Text)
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
	if !strings.HasPrefix(filepath.Base(s.Dir), SessionPrefix) {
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
	for _, must := range []string{
		"secretsmanager:GetSecretValue", "ssm:GetParameter*", "sts:GetSessionToken",
		"lambda:GetFunctionConfiguration", "ecs:DescribeTaskDefinition", "ec2:GetConsoleOutput",
		"s3:GetObject", "s3:GetObjectVersion",
	} {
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
			"/Users/me/.npmrc", "/Users/me/.git-credentials",
			"/Users/me/kc/a.yaml", "/etc/kube/b.yaml", `/Users/me/odd "dir"/cfg`,
		},
	}
	p := SeatbeltProfile(cfg)

	if !strings.HasPrefix(p, "(version 1)\n(allow default)\n") {
		t.Errorf("profile header:\n%s", p)
	}
	for _, sub := range []string{".aws", ".kube", ".ssh", ".config/gcloud", ".config/gh", ".npmrc", ".git-credentials"} {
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
	got, files := defaultDenyPaths(home, []string{
		"KUBECONFIG=" + kcA + string(os.PathListSeparator) + kcB + string(os.PathListSeparator),
		"AWS_SHARED_CREDENTIALS_FILE=" + filepath.Join(other, "creds"),
		"GOOGLE_APPLICATION_CREDENTIALS=relative/key.json", // not absolute: ignored
		"AWS_CONFIG_FILE=" + filepath.Join(home, ".aws", "config"),
	})
	want := []string{
		filepath.Join(home, ".aws"), filepath.Join(home, ".kube"), filepath.Join(home, ".ssh"),
		filepath.Join(home, ".config", "gcloud"), filepath.Join(home, ".config", "gh"),
		filepath.Join(home, ".npmrc"), filepath.Join(home, ".git-credentials"),
		filepath.Join(other, "creds"), filepath.Join(home, ".aws", "config"), kcA, kcB,
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("defaultDenyPaths:\n got %v\nwant %v", got, want)
	}
	for _, p := range []string{filepath.Join(home, ".npmrc"), filepath.Join(home, ".git-credentials"), filepath.Join(other, "creds"), filepath.Join(home, ".aws", "config"), kcA, kcB} {
		if !files[p] {
			t.Errorf("%s names a file and must be hinted as one", p)
		}
	}
	if files[filepath.Join(home, ".aws")] || len(files) != 6 {
		t.Errorf("only .npmrc, .git-credentials and the env-named files are files: %v", files)
	}
	if w := workDirWarning(SandboxConfig{WorkDir: filepath.Join(home, ".kube", "x"), DenyPaths: got}); len(w) != 1 {
		t.Errorf("expected a warning for a working dir inside ~/.kube, got %v", w)
	}
	if w := workDirWarning(SandboxConfig{WorkDir: home, DenyPaths: got}); len(w) != 0 {
		t.Errorf("$HOME as working dir is fine (denies still win), got %v", w)
	}
}

// fakeFS is an in-memory tree for the sandbox planners. Paths are written
// POSIX-style and converted with fp, so the tests run on every OS.
type fakeFS struct {
	dirs, files map[string]bool
	links       map[string]string
}

func fp(p string) string { return filepath.FromSlash(p) }

func newFakeFS() *fakeFS {
	return &fakeFS{dirs: map[string]bool{fp("/"): true}, files: map[string]bool{}, links: map[string]string{}}
}

func (f *fakeFS) addParents(p string) {
	for d := filepath.Dir(p); !f.dirs[d]; d = filepath.Dir(d) {
		f.dirs[d] = true
	}
}

func (f *fakeFS) dir(ps ...string) *fakeFS {
	for _, p := range ps {
		f.dirs[fp(p)] = true
		f.addParents(fp(p))
	}
	return f
}

func (f *fakeFS) file(ps ...string) *fakeFS {
	for _, p := range ps {
		f.files[fp(p)] = true
		f.addParents(fp(p))
	}
	return f
}

func (f *fakeFS) link(p, target string) *fakeFS {
	f.links[fp(p)] = fp(target)
	f.addParents(fp(p))
	return f
}

func (f *fakeFS) Readlink(p string) (string, bool) {
	t, ok := f.links[p]
	return t, ok
}

func (f *fakeFS) Stat(p string) (bool, bool) {
	for i := 0; i < maxLinkDepth; i++ {
		t, ok := f.links[p]
		if !ok {
			break
		}
		if !isAbsPath(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		p = filepath.Clean(t)
	}
	return f.dirs[p] || f.files[p], f.dirs[p]
}

func TestResolvePathLongestExistingParent(t *testing.T) {
	// macOS layout: /tmp and /var are symlinks into /private.
	fsys := newFakeFS().
		dir("/private/tmp", "/private/var/folders/xy", "/Users/me/dotfiles/aws").
		link("/tmp", "private/tmp").
		link("/var", "/private/var").
		link("/Users/me/.aws", "dotfiles/aws").
		link("/Users/me/.kube", "/Users/me/dotfiles/kube"). // dangling
		link("/Users/me/loop", "/Users/me/loop")
	for in, want := range map[string]string{
		"/tmp/kc/new.yaml":           "/private/tmp/kc/new.yaml", // missing below a symlinked ancestor
		"/var/folders/xy/kubeconfig": "/private/var/folders/xy/kubeconfig",
		"/Users/me/.aws":             "/Users/me/dotfiles/aws", // symlinked dotfiles dir
		"/Users/me/.aws/config":      "/Users/me/dotfiles/aws/config",
		"/Users/me/.kube/config":     "/Users/me/dotfiles/kube/config", // dangling link is followed
		"/Users/me/plain":            "/Users/me/plain",
		"/nowhere/at/all":            "/nowhere/at/all",
		"/Users/me/loop/x":           "/Users/me/loop/x", // link loop terminates
	} {
		if got := resolvePath(fsys, fp(in)); got != fp(want) {
			t.Errorf("resolvePath(%s) = %s, want %s", in, got, fp(want))
		}
	}
}

func TestResolvePathRealSymlinks(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir()) // /private/var/... on macOS
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "dotfiles", "aws")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(base, ".aws")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(base, "dotfiles", "kube"), filepath.Join(base, ".kube")); err != nil {
		t.Fatal(err)
	}
	// An unresolved temp dir exercises resolving the root itself (/var ->
	// /private/var on macOS). Windows runners hand out 8.3 short names
	// (C:\Users\RUNNER~1\...) that EvalSymlinks expands but resolvePath, which
	// only follows links, leaves alone: start from the long form there.
	rawTmp := t.TempDir()
	if runtime.GOOS == "windows" {
		if rawTmp, err = filepath.EvalSymlinks(rawTmp); err != nil {
			t.Fatal(err)
		}
	}
	for in, want := range map[string]string{
		filepath.Join(base, ".aws"):                  real,
		filepath.Join(base, ".aws", "sub", "config"): filepath.Join(real, "sub", "config"),
		filepath.Join(base, ".kube", "config"):       filepath.Join(base, "dotfiles", "kube", "config"),
		filepath.Join(rawTmp, "missing", "x.yml"):    "",
	} {
		got := resolvePath(osFS{}, in)
		if want == "" { // unresolved temp dir: compare against EvalSymlinks of the existing part
			parent, _ := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(in)))
			want = filepath.Join(parent, "missing", "x.yml")
		}
		if got != want {
			t.Errorf("resolvePath(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestPlanBwrapMountsSymlinkedAndMissing(t *testing.T) {
	fsys := newFakeFS().
		dir("/h/dotfiles/aws", "/h/.kube", "/h/kc", "/s/empty").
		file("/h/creds.ini", "/h/dotfiles/aws/config").
		link("/h/.aws", "dotfiles/aws").
		link("/h/gcloud", "/h/dotfiles/gcloud") // dangling
	cfg := SandboxConfig{
		DenyPaths: []string{
			fp("/h/.aws"), fp("/h/.kube"), fp("/h/.ssh"), fp("/h/.config/gh"), fp("/h/creds.ini"),
			fp("/h/.aws/config"),    // under a covered dir: dropped
			fp("/h/kc/new.yaml"),    // missing file
			fp("/h/gcloud"),         // dangling dotfiles link
			fp("/h/creds.ini/nope"), // parent is a file: nothing can be created
		},
		FileHints: map[string]bool{fp("/h/.aws/config"): true, fp("/h/kc/new.yaml"): true, fp("/h/creds.ini"): true},
	}
	got := planBwrapMounts(cfg, fsys)
	want := []bwrapMount{
		{Target: fp("/h/.config"), Dir: true, Create: true}, // first missing component of ~/.config/gh
		{Target: fp("/h/.kube"), Dir: true},
		{Target: fp("/h/.ssh"), Dir: true, Create: true},
		{Target: fp("/h/creds.ini")},
		{Target: fp("/h/dotfiles/aws"), Dir: true}, // the real target of ~/.aws
		{Target: fp("/h/dotfiles/gcloud"), Dir: true, Create: true},
		{Target: fp("/h/kc/new.yaml"), Create: true},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("planBwrapMounts:\n got %v\nwant %v", got, want)
	}

	args := BwrapArgs(SandboxConfig{WorkDir: "/work"}, got, "/s/empty", 3, []string{"claude", "--resume"})
	joined := strings.Join(args, " ")
	for _, w := range []string{
		"--die-with-parent", "--unshare-pid --bind / / --dev-bind /dev /dev --proc /proc", "--seccomp 3",
		"--ro-bind /s/empty " + fp("/h/dotfiles/aws"), "--ro-bind /s/empty " + fp("/h/.ssh"),
		"--ro-bind /dev/null " + fp("/h/creds.ini"), "--ro-bind /dev/null " + fp("/h/kc/new.yaml"),
		"--chdir /work",
	} {
		if !strings.Contains(joined, w) {
			t.Errorf("bwrap args missing %q:\n%s", w, joined)
		}
	}
	if hasArg(args, "--new-session") {
		t.Errorf("--new-session detaches the controlling terminal (/dev/tty ENXIO, no Ctrl-C):\n%s", joined)
	}
	if !strings.HasSuffix(joined, "-- claude --resume") {
		t.Errorf("command must come last: %s", joined)
	}
	if hasArg(BwrapArgs(SandboxConfig{}, nil, "/e", -1, []string{"x"}), "--seccomp") {
		t.Error("no seccomp fd => no --seccomp")
	}
}

// ~/.npmrc and ~/.git-credentials are files: they must be masked with
// /dev/null, never with a directory, whether they exist, are dotfiles links or
// are missing.
func TestDefaultFileStoresAreMaskedAsFiles(t *testing.T) {
	home := t.TempDir()
	npmrc, gitCreds := filepath.Join(home, ".npmrc"), filepath.Join(home, ".git-credentials")
	dotfile := filepath.Join(home, "dotfiles", "npmrc")
	paths, hints := defaultDenyPaths(home, nil)
	cfg := SandboxConfig{DenyPaths: paths, FileHints: hints}

	for _, tc := range []struct {
		name string
		fsys *fakeFS
		want []bwrapMount
	}{
		{"existing", newFakeFS().file(npmrc, gitCreds), []bwrapMount{{Target: npmrc}, {Target: gitCreds}}},
		{"symlinked", newFakeFS().file(dotfile, gitCreds).link(npmrc, dotfile), []bwrapMount{{Target: dotfile}, {Target: gitCreds}}},
		{"missing", newFakeFS().dir(home), []bwrapMount{{Target: npmrc, Create: true}, {Target: gitCreds, Create: true}}},
	} {
		mounts := planBwrapMounts(cfg, tc.fsys)
		args := strings.Join(BwrapArgs(cfg, mounts, "/s/empty", -1, []string{"x"}), " ")
		for _, w := range tc.want {
			found := false
			for _, m := range mounts {
				found = found || m == w
			}
			if !found {
				t.Errorf("%s: no mount %+v in %+v", tc.name, w, mounts)
			}
			if !strings.Contains(args, "--ro-bind /dev/null "+w.Target) {
				t.Errorf("%s: %s is not covered by /dev/null:\n%s", tc.name, w.Target, args)
			}
		}
	}
}

func TestCreatePlaceholdersAndCleanup(t *testing.T) {
	base := t.TempDir()
	existing := filepath.Join(base, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	newDir, newFile := filepath.Join(base, ".aws"), filepath.Join(base, "kc.yaml")
	raced := filepath.Join(base, "raced") // planned as a dir, but a file appeared
	if err := os.WriteFile(raced, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mounts, cleanup, warn := createPlaceholders(t.TempDir(), func() []bwrapMount {
		return []bwrapMount{
			{Target: existing, Dir: true},
			{Target: newDir, Dir: true, Create: true},
			{Target: newFile, Create: true},
			{Target: raced, Dir: true, Create: true},
			{Target: filepath.Join(base, "no", "parent"), Dir: true, Create: true}, // cannot create: dropped
		}
	})
	if warn != nil {
		t.Errorf("unexpected warning: %v", warn)
	}
	want := []bwrapMount{{Target: existing, Dir: true}, {Target: newDir, Dir: true, Create: true}, {Target: newFile, Create: true}, {Target: raced}}
	if fmt.Sprint(mounts) != fmt.Sprint(want) {
		t.Errorf("mounts:\n got %v\nwant %v", mounts, want)
	}
	if st, err := os.Stat(newDir); err != nil || !st.IsDir() {
		t.Fatalf("placeholder dir not created: %v", err)
	}
	if st, err := os.Stat(newFile); err != nil || st.Size() != 0 {
		t.Fatalf("placeholder file not created: %v", err)
	}
	// The user writes a real config into one placeholder during the session.
	if err := os.WriteFile(newFile, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if _, err := os.Stat(newDir); !os.IsNotExist(err) {
		t.Errorf("empty placeholder dir should be removed: %v", err)
	}
	if b, err := os.ReadFile(newFile); err != nil || len(b) == 0 {
		t.Errorf("non-empty file must be kept: %v", err)
	}
	if _, err := os.Stat(existing); err != nil {
		t.Errorf("pre-existing dir must be untouched: %v", err)
	}
}

// runBPF interprets the subset of classic BPF that tiocstiFilter emits.
func runBPF(t *testing.T, prog []bpfInsn, nr int32, arch uint32, arg1 uint64) uint32 {
	t.Helper()
	var data [64]byte
	binary.LittleEndian.PutUint32(data[0:], uint32(nr))
	binary.LittleEndian.PutUint32(data[4:], arch)
	binary.LittleEndian.PutUint64(data[24:], arg1)
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.Code {
		case bpfLdAbsW:
			a = binary.LittleEndian.Uint32(data[in.K:])
		case bpfJeqK:
			if a == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfRetK:
			return in.K
		default:
			t.Fatalf("unexpected opcode %#x at %d", in.Code, pc)
		}
	}
	t.Fatal("program fell off the end")
	return 0
}

func TestTIOCSTISeccompFilter(t *testing.T) {
	prog := tiocstiFilter()
	deny, allow := uint32(seccompRetErrno|errnoEPERM), uint32(seccompRetAllow)
	const (
		x8664, i386, arm64, arm = 0xC000003E, 0x40000003, 0xC00000B7, 0x40000028
	)
	for _, c := range []struct {
		name string
		nr   int32
		arch uint32
		arg  uint64
		want uint32
	}{
		{"x86_64 TIOCSTI", 16, x8664, ioctlTIOCSTI, deny},
		{"x86_64 TIOCSTI high bits", 16, x8664, 0xdead0000_00005412, deny}, // kernel truncates cmd to 32 bits
		{"x86_64 TIOCLINUX", 16, x8664, ioctlTIOCLINUX, deny},
		{"x86_64 TCGETS", 16, x8664, 0x5401, allow},
		{"x86_64 TIOCSPGRP", 16, x8664, 0x5410, allow},
		{"x86_64 other syscall", 1, x8664, ioctlTIOCSTI, allow},
		{"x32 TIOCSTI", 0x40000000 + 514, x8664, ioctlTIOCSTI, deny},
		{"i386 TIOCSTI", 54, i386, ioctlTIOCSTI, deny},
		{"i386 nr 16 is not ioctl", 16, i386, ioctlTIOCSTI, allow},
		{"aarch64 TIOCSTI", 29, arm64, ioctlTIOCSTI, deny},
		{"arm TIOCLINUX", 54, arm, ioctlTIOCLINUX, deny},
		{"unknown arch", 16, 0x12345678, ioctlTIOCSTI, allow},
	} {
		if got := runBPF(t, prog, c.nr, c.arch, c.arg); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
	if b := encodeBPF(prog); len(b) != 8*len(prog) || binary.LittleEndian.Uint16(b) != bpfLdAbsW {
		t.Errorf("sock_filter encoding: %d bytes for %d insns", len(b), len(prog))
	}
}

func TestBwrapFailureHint(t *testing.T) {
	for _, msg := range []string{
		"bwrap: setting up uid map: Permission denied",
		"bwrap: No permissions to creating new namespace, likely because the kernel does not allow non-privileged user namespaces.",
		"bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted",
	} {
		if h := bwrapFailureHint(msg); !strings.Contains(h, "Ubuntu 24.04") || !strings.Contains(h, "AppArmor") {
			t.Errorf("no AppArmor hint for %q: %q", msg, h)
		}
	}
	if h := bwrapFailureHint("bwrap: execvp claude: No such file or directory"); h != "" {
		t.Errorf("unrelated error got a hint: %q", h)
	}
}

func TestSessionSocketPathIsShort(t *testing.T) {
	withTmp := newFakeFS()
	withTmp.dirs["/tmp"] = true // chooseSessionParent probes the literal Unix path
	if got := chooseSessionParent("darwin", withTmp); got != "/tmp" {
		t.Errorf("darwin with /tmp: %q", got)
	}
	if got := chooseSessionParent("linux", newFakeFS()); got != "" {
		t.Errorf("no /tmp => fall back to os.TempDir(), got %q", got)
	}
	if got := chooseSessionParent("windows", newFakeFS().dir("/tmp")); got != "" {
		t.Errorf("windows uses os.TempDir(), got %q", got)
	}
	if maxSocketPath("darwin") != 104 || maxSocketPath("linux") != 108 {
		t.Error("sun_path limits")
	}

	s, err := NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sock := filepath.Join(s.Dir, SocketName)
	if len(sock) >= 104 {
		t.Errorf("socket path %s is %d bytes; macOS allows 103", sock, len(sock))
	}
	if runtime.GOOS != "windows" && sessionParent() == "/tmp" && !strings.HasPrefix(s.Dir, "/tmp/"+SessionPrefix) {
		t.Errorf("session dir %s should live under /tmp", s.Dir)
	}
	if _, err := ListenElevation(strings.Repeat("d", 120)); err == nil || !strings.Contains(err.Error(), "AF_UNIX") {
		t.Errorf("over-long socket path must be rejected up front, got %v", err)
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

// externalPrompter models a user who never touches the agent's terminal and
// answers with `keyhole approve` from a second one.
type externalPrompter struct {
	mu    sync.Mutex
	texts []string
}

func (p *externalPrompter) Confirm(req PromptRequest) (bool, error) {
	p.mu.Lock()
	p.texts = append(p.texts, req.Text)
	p.mu.Unlock()
	select {
	case d := <-req.External:
		return d, nil
	case <-time.After(20 * time.Second):
		return false, errors.New("no decision")
	}
}

func (p *externalPrompter) waitPrompt(t *testing.T, n int) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		if len(p.texts) >= n {
			s := p.texts[n-1]
			p.mu.Unlock()
			return s
		}
		p.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("prompt never shown")
	return ""
}

var approveHint = regexp.MustCompile(`keyhole approve --session (\S+) ([0-9A-Z]{4}-[0-9A-Z]{4})`)

func TestElevationApproveFromSecondTerminal(t *testing.T) {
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
	prompter := &externalPrompter{}
	elev := &Elevator{Creds: creds, Prompt: prompter, SessionDir: s.Dir}
	defer elev.Close()
	l, err := ListenElevation(s.Dir)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer l.Close()
	go elev.Serve(context.Background(), l)

	if r, err := ApproveElevation(s.Dir, "AAAA-AAAA"); err != nil || r.OK || r.Message != errNoPending {
		t.Fatalf("approve with nothing pending: %+v %v", r, err)
	}

	type result struct {
		resp ElevationResponse
		err  error
	}
	request := func() chan result {
		ch := make(chan result, 1)
		go func() {
			r, err := RequestElevation(s.Dir, ElevationRequest{Reason: "terraform apply", Duration: "10m"})
			ch <- result{r, err}
		}()
		return ch
	}

	// Approved with the code from the prompt.
	done := request()
	m := approveHint.FindStringSubmatch(prompter.waitPrompt(t, 1))
	if m == nil || m[1] != s.Dir {
		t.Fatalf("prompt lacks a `keyhole approve --session <dir> <code>` hint: %q", prompter.texts[0])
	}
	code := m[2]
	if r, _ := ApproveElevation(s.Dir, "ZZZZ-ZZZZ"); r.OK || !strings.Contains(r.Message, "wrong") {
		t.Fatalf("wrong code accepted: %+v", r)
	}
	if r, err := ApproveElevation(s.Dir, strings.ToLower(strings.ReplaceAll(code, "-", ""))); err != nil || !r.OK {
		t.Fatalf("correct code (any case, no dash) rejected: %+v %v", r, err)
	}
	res := <-done
	if res.err != nil || !res.resp.OK {
		t.Fatalf("requester: %+v %v", res.resp, res.err)
	}
	if strings.Contains(res.resp.Message, code) {
		t.Error("the approval code must never be sent to the requesting agent")
	}
	if !strings.Contains(readCreds(t, s), "ASIAELEVATEDKEY00001") {
		t.Error("credentials were not elevated")
	}
	if r, _ := ApproveElevation(s.Dir, code); r.OK {
		t.Error("an approval code must be single-use")
	}

	// Guessing: the third wrong code denies the request.
	done = request()
	prompter.waitPrompt(t, 2)
	for i := 0; i < maxApproveFailures; i++ {
		if r, _ := ApproveElevation(s.Dir, "0000-0000"); r.OK {
			t.Fatal("guess accepted")
		}
	}
	if res := <-done; res.resp.OK || !strings.Contains(res.resp.Message, "denied") {
		t.Errorf("request should be denied after %d wrong codes: %+v", maxApproveFailures, res.resp)
	}
}

func TestElevationPausesAgentDuringPrompt(t *testing.T) {
	var (
		mu     sync.Mutex
		events []string
	)
	record := func(e string) { mu.Lock(); events = append(events, e); mu.Unlock() }
	prompter := &recordingPrompter{record: record}
	e := &Elevator{
		Creds:  &CredentialManager{AWS: &AWSProvider{}, Deadline: time.Now().Add(time.Hour)},
		Prompt: prompter,
		Pause: func() func() {
			record("pause")
			return func() { record("resume") }
		},
	}
	if r := e.Handle(ElevationRequest{Reason: "x"}); r.OK {
		t.Fatalf("denied prompt approved: %+v", r)
	}
	if got := strings.Join(events, ","); got != "pause,prompt,resume" {
		t.Errorf("events = %s, want pause,prompt,resume", got)
	}
	if !strings.Contains(prompter.last, "paused") {
		t.Errorf("prompt should say the agent is paused: %q", prompter.last)
	}

	e.Pause = func() func() { return nil } // could not pause (no job control)
	e.Handle(ElevationRequest{Reason: "x"})
	if strings.Contains(prompter.last, "paused") {
		t.Errorf("prompt must not claim a pause that did not happen: %q", prompter.last)
	}
}

type recordingPrompter struct {
	record func(string)
	last   string
}

func (p *recordingPrompter) Confirm(req PromptRequest) (bool, error) {
	p.record("prompt")
	p.last = req.Text
	return false, nil
}

func TestPauseProcessGroupStopsAndContinues(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no process groups / SIGSTOP on Windows")
	}
	cmd := osexec.Command("sleep", "30")
	setOwnProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	state := func() string {
		out, _ := osexec.Command("ps", "-o", "stat=", "-p", fmt.Sprint(cmd.Process.Pid)).Output()
		return strings.TrimSpace(string(out))
	}
	waitState := func(want func(string) bool, what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !want(state()) {
			if time.Now().After(deadline) {
				t.Fatalf("process never became %s (state %q)", what, state())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	resume, err := pauseProcessGroup(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	waitState(func(s string) bool { return strings.HasPrefix(s, "T") }, "stopped")
	resume()
	waitState(func(s string) bool { return s != "" && !strings.HasPrefix(s, "T") }, "running")
}

func TestNormalizeApprovalCode(t *testing.T) {
	c, err := newApprovalCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 9 || c[4] != '-' || normalizeCode(c) != c {
		t.Errorf("code %q is not in normal form", c)
	}
	if got := normalizeCode(" o1il-23zz "); got != "0111-23ZZ" {
		t.Errorf("normalizeCode = %q", got)
	}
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
