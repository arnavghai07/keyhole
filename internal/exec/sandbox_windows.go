//go:build windows

package exec

import "fmt"

// Windows has no unprivileged per-process filesystem sandbox comparable to
// Seatbelt or bubblewrap. keyhole still strips ambient credential env vars and
// redirects AWS/kube/gh/gcloud lookups (AWS_*_FILE, KUBECONFIG, GH_CONFIG_DIR,
// CLOUDSDK_CONFIG) into the session dir. USERPROFILE/HOME are deliberately
// left alone: rewriting them would also hide the agent's own config and login.
func wrapSandbox(cfg SandboxConfig, argv []string) (SandboxResult, error) {
	if cfg.Strict {
		return SandboxResult{}, fmt.Errorf("Windows has no filesystem isolation backend; refusing to run with --strict")
	}
	return SandboxResult{Argv: argv, Backend: "env-only", Warnings: []string{
		"Windows: no OS-level filesystem isolation. Credential env vars were stripped and CLI lookups " +
			"redirected to the session dir, but files under %USERPROFILE%\\.aws, .kube, .ssh, " +
			".config\\gcloud, .config\\gh, .npmrc and .git-credentials are still readable by the agent. For real isolation run the " +
			"agent under a separate Windows account, in Windows Sandbox, or in WSL2 with bubblewrap.",
	}}, nil
}
