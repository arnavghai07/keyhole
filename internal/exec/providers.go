package exec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	osexec "os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CommandRunner runs an external CLI (aws, kubectl) with an explicit env and
// returns its stdout. It is an interface so tests can fake the CLIs.
type CommandRunner interface {
	Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := osexec.CommandContext(ctx, name, args...)
	cmd.Env = env
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		// Only the subcommand is echoed; arguments may be long (policies).
		sub := name
		if len(args) >= 2 {
			sub += " " + args[0] + " " + args[1]
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 500 {
			msg = msg[:500] + "..."
		}
		if msg != "" {
			return nil, fmt.Errorf("%s: %w: %s", sub, err, msg)
		}
		return nil, fmt.Errorf("%s: %w", sub, err)
	}
	return out, nil
}

// ---------------------------------------------------------------- AWS ----

type policyStatement struct {
	Sid      string   `json:"Sid"`
	Effect   string   `json:"Effect"`
	Action   []string `json:"Action"`
	Resource string   `json:"Resource"`
}

type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

// readOnlyActions is what the inline session policy allows.
var readOnlyActions = []string{"*:Describe*", "*:Get*", "*:List*"}

// secretReadActions match the read-only allow list (Describe*/Get*/List*) but
// hand out secrets, new credentials or bulk data, so the read-only session
// policy denies them explicitly. Besides the obvious secret stores this covers
// places where secrets routinely end up in plaintext: Lambda environment
// variables, ECS container definitions, EC2 console output, and S3 object
// contents (read-only means metadata, not the data itself).
var secretReadActions = []string{
	"secretsmanager:GetSecretValue",
	"ssm:GetParameter*",
	"sts:GetSessionToken",
	"sts:GetFederationToken",
	"sso:GetRoleCredentials",
	"ecr:GetAuthorizationToken",
	"codeartifact:GetAuthorizationToken",
	"cognito-identity:GetCredentialsForIdentity",
	"cognito-identity:GetOpenIdToken*",
	"redshift:GetClusterCredentials*",
	"ec2:GetPasswordData",
	"lightsail:GetInstanceAccessDetails",
	"lambda:GetFunction",
	"lambda:GetFunctionConfiguration",
	"ecs:DescribeTaskDefinition",
	"ec2:GetConsoleOutput",
	"s3:GetObject",
	"s3:GetObjectVersion",
}

// ReadOnlySessionPolicy returns the compact inline session policy passed to
// sts:AssumeRole for --profile readonly. Effective permissions are the
// intersection of the role's policies and this document, so the ambient role
// is genuinely downscoped. AWS caps plaintext session policies at 2048 chars.
func ReadOnlySessionPolicy() string {
	doc := policyDocument{
		Version: "2012-10-17",
		Statement: []policyStatement{
			{Sid: "KeyholeReadOnly", Effect: "Allow", Action: readOnlyActions, Resource: "*"},
			{Sid: "KeyholeNoSecretReads", Effect: "Deny", Action: secretReadActions, Resource: "*"},
		},
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

// AWSCredentials are temporary STS credentials. They are never logged.
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// AWSProvider mints credentials by assuming RoleARN with the ambient
// credentials of the parent process (via the aws CLI).
type AWSProvider struct {
	RoleARN string
	Runner  CommandRunner
	Env     []string // ambient env used to call STS
	User    string   // for the role session name (shows up in CloudTrail)
	now     func() time.Time
}

const (
	stsMinDuration = 15 * time.Minute
	stsMaxDuration = 12 * time.Hour
)

func clampSTS(d time.Duration) time.Duration {
	if d < stsMinDuration {
		return stsMinDuration
	}
	if d > stsMaxDuration {
		return stsMaxDuration
	}
	return d
}

var sessionNameUnsafe = regexp.MustCompile(`[^\w+=,.@-]`)

func (p *AWSProvider) sessionName(readOnly bool) string {
	mode := "ro"
	if !readOnly {
		mode = "elevated"
	}
	now := time.Now
	if p.now != nil {
		now = p.now
	}
	user := sessionNameUnsafe.ReplaceAllString(p.User, "")
	if user == "" {
		user = "user"
	}
	name := fmt.Sprintf("keyhole-%s-%s-%d", mode, user, now().Unix())
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

// AssumeRole mints credentials for dur (clamped to STS limits). With readOnly
// the inline session policy is attached; otherwise the role's full
// permissions apply.
func (p *AWSProvider) AssumeRole(ctx context.Context, readOnly bool, dur time.Duration) (*AWSCredentials, error) {
	args := []string{"sts", "assume-role",
		"--role-arn", p.RoleARN,
		"--role-session-name", p.sessionName(readOnly),
		"--duration-seconds", strconv.Itoa(int(clampSTS(dur).Seconds())),
		"--output", "json",
	}
	if readOnly {
		args = append(args, "--policy", ReadOnlySessionPolicy())
	}
	out, err := p.Runner.Run(ctx, p.Env, "aws", args...)
	if err != nil {
		return nil, fmt.Errorf("assume role %s: %w", p.RoleARN, err)
	}
	var resp struct {
		Credentials struct {
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			SessionToken    string `json:"SessionToken"`
			Expiration      string `json:"Expiration"`
		} `json:"Credentials"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("assume role %s: unexpected aws output: %w", p.RoleARN, err)
	}
	c := resp.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" {
		return nil, fmt.Errorf("assume role %s: response is missing credentials", p.RoleARN)
	}
	exp, _ := time.Parse(time.RFC3339, c.Expiration)
	return &AWSCredentials{c.AccessKeyID, c.SecretAccessKey, c.SessionToken, exp}, nil
}

func renderAWSCredentials(c *AWSCredentials, label string) []byte {
	var b strings.Builder
	b.WriteString("# Managed by keyhole exec. Replaced atomically; do not edit.\n")
	if c == nil {
		b.WriteString("# No AWS credentials are granted to this session.\n")
		return []byte(b.String())
	}
	fmt.Fprintf(&b, "# grant: %s\n", label)
	if !c.Expiration.IsZero() {
		fmt.Fprintf(&b, "# expires: %s\n", c.Expiration.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "[default]\naws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n",
		c.AccessKeyID, c.SecretAccessKey, c.SessionToken)
	return []byte(b.String())
}

func renderAWSConfig(region string) []byte {
	s := "# Managed by keyhole exec.\n[default]\n"
	if region != "" {
		s += "region = " + region + "\n"
	}
	return []byte(s)
}

// ---------------------------------------------------------- Kubernetes ----

type namedCluster struct {
	Name    string          `json:"name"`
	Cluster json.RawMessage `json:"cluster"`
}

type kubeContext struct {
	Cluster   string `json:"cluster"`
	User      string `json:"user"`
	Namespace string `json:"namespace,omitempty"`
}

type namedContext struct {
	Name    string      `json:"name"`
	Context kubeContext `json:"context"`
}

type namedUser struct {
	Name string          `json:"name"`
	User json.RawMessage `json:"user"`
}

type kubeConfig struct {
	APIVersion     string          `json:"apiVersion"`
	Kind           string          `json:"kind"`
	Preferences    json.RawMessage `json:"preferences,omitempty"`
	Clusters       []namedCluster  `json:"clusters"`
	Contexts       []namedContext  `json:"contexts"`
	Users          []namedUser     `json:"users"`
	CurrentContext string          `json:"current-context"`
}

func newKubeConfig() kubeConfig {
	return kubeConfig{APIVersion: "v1", Kind: "Config", Preferences: json.RawMessage("{}"),
		Clusters: []namedCluster{}, Contexts: []namedContext{}, Users: []namedUser{}}
}

// EmptyKubeconfig grants no cluster access at all.
func EmptyKubeconfig() []byte {
	b, _ := json.MarshalIndent(newKubeConfig(), "", "  ")
	return b
}

// ErrNoKubeContext means the requested (or current) context does not exist.
var ErrNoKubeContext = errors.New("kubeconfig context not found")

// pickContext returns the named context, its cluster and its user from a
// flattened kubeconfig (`kubectl config view --raw --flatten -o json`).
func pickContext(raw []byte, name string) (namedContext, namedCluster, *namedUser, error) {
	var cfg kubeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return namedContext{}, namedCluster{}, nil, fmt.Errorf("parse kubeconfig: %w", err)
	}
	if name == "" {
		name = cfg.CurrentContext
	}
	var ctx *namedContext
	for i := range cfg.Contexts {
		if cfg.Contexts[i].Name == name {
			ctx = &cfg.Contexts[i]
			break
		}
	}
	if name == "" || ctx == nil {
		return namedContext{}, namedCluster{}, nil, ErrNoKubeContext
	}
	for _, c := range cfg.Clusters {
		if c.Name == ctx.Context.Cluster {
			var user *namedUser
			for i := range cfg.Users {
				if cfg.Users[i].Name == ctx.Context.User {
					user = &cfg.Users[i]
					break
				}
			}
			return *ctx, c, user, nil
		}
	}
	return namedContext{}, namedCluster{}, nil, fmt.Errorf("%w: cluster %q of context %q is undefined", ErrNoKubeContext, ctx.Context.Cluster, name)
}

// StripKubeconfig reduces a flattened kubeconfig to exactly one context (the
// named one, or current-context), its cluster and its user. Every other
// context, cluster and credential is dropped, so `kubectl --context prod`
// has nothing to jump to.
func StripKubeconfig(raw []byte, context string) ([]byte, error) {
	ctx, cluster, user, err := pickContext(raw, context)
	if err != nil {
		return nil, err
	}
	out := newKubeConfig()
	out.Clusters = []namedCluster{cluster}
	out.Contexts = []namedContext{ctx}
	if user != nil {
		out.Users = []namedUser{*user}
	}
	out.CurrentContext = ctx.Name
	return json.MarshalIndent(out, "", "  ")
}

// TokenKubeconfig builds a standalone single-context kubeconfig that talks to
// the cluster of the given (or current) context as a service account token.
func TokenKubeconfig(raw []byte, context, namespace, sa, token string) ([]byte, error) {
	ctx, cluster, _, err := pickContext(raw, context)
	if err != nil {
		return nil, err
	}
	userName := "keyhole-sa-" + namespace + "-" + sa
	userJSON, _ := json.Marshal(map[string]string{"token": token})
	out := newKubeConfig()
	out.Clusters = []namedCluster{cluster}
	out.Users = []namedUser{{Name: userName, User: userJSON}}
	out.Contexts = []namedContext{{Name: ctx.Name, Context: kubeContext{Cluster: cluster.Name, User: userName, Namespace: namespace}}}
	out.CurrentContext = ctx.Name
	return json.MarshalIndent(out, "", "  ")
}

// ParseServiceAccount splits "namespace/name".
func ParseServiceAccount(s string) (ns, name string, err error) {
	ns, name, ok := strings.Cut(s, "/")
	valid := regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
	if !ok || !valid.MatchString(ns) || !valid.MatchString(name) {
		return "", "", fmt.Errorf("invalid service account %q: want <namespace>/<serviceaccount>", s)
	}
	return ns, name, nil
}

const kubeTokenMin = 10 * time.Minute // TokenRequest minimum

// KubeProvider renders the session kubeconfig.
type KubeProvider struct {
	Runner     CommandRunner
	Env        []string // ambient env (ambient KUBECONFIG) for kubectl
	SA         string   // "ns/name" for the baseline token, optional
	ElevatedSA string   // "ns/name" minted on elevation, optional
	Strict     bool     // no SA => empty kubeconfig instead of stripped one
	Context    string   // kubeconfig context to use instead of current-context, optional

	once   sync.Once
	raw    []byte
	rawErr error
}

func (k *KubeProvider) ambient(ctx context.Context) ([]byte, error) {
	k.once.Do(func() {
		k.raw, k.rawErr = k.Runner.Run(ctx, k.Env, "kubectl", "config", "view", "--raw", "--flatten", "-o", "json")
	})
	return k.raw, k.rawErr
}

// Render returns the kubeconfig for the baseline (elevated=false) or elevated
// grant, plus a human-readable description and any warnings.
func (k *KubeProvider) Render(ctx context.Context, elevated bool, dur time.Duration) (cfg []byte, desc string, warnings []string, err error) {
	sa := k.SA
	if elevated && k.ElevatedSA != "" {
		sa = k.ElevatedSA
	}
	if sa == "" {
		if k.Strict {
			return EmptyKubeconfig(), "none (strict)", nil, nil
		}
		raw, err := k.ambient(ctx)
		if err != nil {
			return EmptyKubeconfig(), "none", []string{"kubectl unavailable, session kubeconfig is empty: " + err.Error()}, nil
		}
		out, err := StripKubeconfig(raw, k.Context)
		if errors.Is(err, ErrNoKubeContext) {
			if k.Context != "" {
				return nil, "", nil, fmt.Errorf("--kube-context %q: %w", k.Context, err)
			}
			return EmptyKubeconfig(), "none (no current-context)", nil, nil
		}
		if err != nil {
			return nil, "", nil, err
		}
		if k.Context != "" {
			return out, "context " + k.Context + " only (ambient user)", nil, nil
		}
		cur, _, _, _ := pickContext(raw, "")
		return out, "current context " + cur.Name + " only (ambient user)", nil, nil
	}

	ns, name, err := ParseServiceAccount(sa)
	if err != nil {
		return nil, "", nil, err
	}
	raw, err := k.ambient(ctx)
	if err != nil {
		return nil, "", nil, fmt.Errorf("read ambient kubeconfig: %w", err)
	}
	if dur < kubeTokenMin {
		dur = kubeTokenMin
	}
	if _, _, _, err := pickContext(raw, k.Context); err != nil {
		return nil, "", nil, fmt.Errorf("mint token for %s: %w", sa, err)
	}
	args := []string{"create", "token", name, "-n", ns, "--duration=" + strconv.Itoa(int(dur.Seconds())) + "s"}
	if k.Context != "" {
		// Mint against the same cluster the session kubeconfig points at.
		args = append([]string{"--context", k.Context}, args...)
	}
	out, err := k.Runner.Run(ctx, k.Env, "kubectl", args...)
	if err != nil {
		return nil, "", nil, fmt.Errorf("mint token for %s: %w", sa, err)
	}
	token := strings.TrimSpace(string(out))
	if token == "" {
		return nil, "", nil, fmt.Errorf("mint token for %s: empty token", sa)
	}
	cfg, err = TokenKubeconfig(raw, k.Context, ns, name, token)
	if err != nil {
		return nil, "", nil, err
	}
	return cfg, "service account " + sa + " token (" + dur.String() + ")", nil, nil
}

// ------------------------------------------------------ Credential set ----

// CredentialManager mints and atomically writes all credential files in the
// session directory. Everything is minted before anything is written, so a
// failed mint never leaves a half-updated set.
type CredentialManager struct {
	Session  *Session
	AWS      *AWSProvider // nil => no AWS access
	Kube     *KubeProvider
	Region   string
	Deadline time.Time // end of the session's baseline grant

	mu  sync.Mutex
	now func() time.Time
}

// Grant describes what is currently written to the session.
type Grant struct {
	Elevated  bool
	AWS       string
	AWSExpiry time.Time
	Kube      string
	Warnings  []string
}

func (m *CredentialManager) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// CanElevate reports whether an elevated grant differs from the baseline.
func (m *CredentialManager) CanElevate() bool {
	return m.AWS != nil || (m.Kube != nil && m.Kube.ElevatedSA != "")
}

// Apply mints the baseline (elevated=false) or elevated grant for dur.
func (m *CredentialManager) Apply(ctx context.Context, elevated bool, dur time.Duration) (Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := Grant{Elevated: elevated, AWS: "none", Kube: "none"}

	var creds *AWSCredentials
	if m.AWS != nil {
		var err error
		if creds, err = m.AWS.AssumeRole(ctx, !elevated, dur); err != nil {
			return g, err
		}
		g.AWSExpiry = creds.Expiration
		if elevated {
			g.AWS = m.AWS.RoleARN + " (full role permissions)"
		} else {
			g.AWS = m.AWS.RoleARN + " (read-only session policy)"
		}
	}
	kubeCfg := EmptyKubeconfig()
	if m.Kube != nil {
		cfg, desc, warns, err := m.Kube.Render(ctx, elevated, dur)
		if err != nil {
			return g, err
		}
		kubeCfg, g.Kube, g.Warnings = cfg, desc, warns
	}

	label := "baseline"
	if elevated {
		label = "elevated"
	}
	if err := m.write(renderAWSCredentials(creds, label), kubeCfg); err != nil {
		return g, err
	}
	return g, nil
}

// Revoke replaces every credential file with an empty one.
func (m *CredentialManager) Revoke() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.write(renderAWSCredentials(nil, ""), EmptyKubeconfig())
}

func (m *CredentialManager) write(awsCreds, kubeCfg []byte) error {
	if err := writeFileAtomic(m.Session.Path("aws", "config"), renderAWSConfig(m.Region), 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(m.Session.Path("aws", "credentials"), awsCreds, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(m.Session.Path("kube", "config"), kubeCfg, 0o600)
}

// remaining is the time left in the baseline grant.
func (m *CredentialManager) remaining() time.Duration {
	return m.Deadline.Sub(m.clock())
}
