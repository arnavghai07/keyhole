package exec

import (
	"sort"
	"strings"
)

// strippedEnv lists ambient credential variables that must never reach the
// child. SDKs prefer env credentials over files, so these are removed in every
// mode, not only when no role is requested.
var strippedEnv = []string{
	// AWS
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CREDENTIAL_EXPIRATION",
	"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
	// Kubernetes
	"KUBECONFIG", "KUBECACHEDIR",
	// GitHub
	"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_CONFIG_DIR",
	// Google Cloud
	"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE",
	"CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "GOOGLE_OAUTH_ACCESS_TOKEN",
	// SSH agent
	"SSH_AUTH_SOCK",
	// Nested keyhole sessions
	"KEYHOLE_SESSION_DIR", "KEYHOLE_PROFILE",
}

// sessionEnv points every credential lookup at the session directory.
func sessionEnv(s *Session, profile string) map[string]string {
	return map[string]string{
		"KEYHOLE_SESSION_DIR":         s.Dir,
		"KEYHOLE_PROFILE":             profile,
		"AWS_SHARED_CREDENTIALS_FILE": s.Path("aws", "credentials"),
		"AWS_CONFIG_FILE":             s.Path("aws", "config"),
		"AWS_EC2_METADATA_DISABLED":   "true", // no fallback to an instance profile
		"KUBECONFIG":                  s.Path("kube", "config"),
		"KUBECACHEDIR":                s.Path("kube", "cache"),
		"GH_CONFIG_DIR":               s.Path("gh"),
		"CLOUDSDK_CONFIG":             s.Path("gcloud"),
	}
}

func envKey(kv string) string {
	if i := strings.IndexByte(kv, '='); i > 0 {
		return kv[:i]
	}
	return "" // e.g. Windows "=C:=C:\dir" pseudo-variables
}

// childEnv removes ambient credentials from base and applies set. Names are
// compared case-insensitively because Windows env names are case-insensitive.
func childEnv(base []string, set map[string]string) []string {
	drop := func(k string) bool {
		if k == "" {
			return false
		}
		for _, s := range strippedEnv {
			if strings.EqualFold(k, s) {
				return true
			}
		}
		for s := range set {
			if strings.EqualFold(k, s) {
				return true
			}
		}
		return false
	}
	out := make([]string, 0, len(base)+len(set))
	for _, kv := range base {
		if !drop(envKey(kv)) {
			out = append(out, kv)
		}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+set[k])
	}
	return out
}

func lookupEnv(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if k := envKey(env[i]); strings.EqualFold(k, key) {
			return env[i][len(k)+1:]
		}
	}
	return ""
}
