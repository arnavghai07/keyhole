# keyhole (PoC)

Zero-dependency, read-only local auditor for AI coding agent credential and secret exposure (Claude Code, Cursor, Codex).

## Quick Check

    go run github.com/arnavghai07/keyhole@latest audit
    go run github.com/arnavghai07/keyhole@latest audit --json [workspace-dir]

keyhole only reads files and environment variables. It never runs external CLIs, never touches the network, and never prints a raw secret: every value is masked (e.g. `AKIA****WXYZ`).

Checks what an AI coding agent inherits in your local environment:
- **AWS**: `AWS_ACCESS_KEY_ID` (static `AKIA` vs temporary `ASIA` keys) and `AWS_PROFILE`, even without `~/.aws`; every profile in the credentials and config files (respects `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE`), including static keys, assumable admin roles, SSO and `credential_process`
- **Kubernetes**: every context across all `$KUBECONFIG` files (or `~/.kube/config`) that points at a non-local cluster. The current context is HIGH. Inactive contexts are MEDIUM, because an agent can still reach them with `kubectl --context <name>`
- **GitHub**: `GH_TOKEN` / `GITHUB_TOKEN` and gh CLI `hosts.yml` tokens
- **GCP**: Application Default Credentials (`application_default_credentials.json`, `GOOGLE_APPLICATION_CREDENTIALS`)
- **SSH**: private keys in `~/.ssh` (unencrypted keys are HIGH) and an inherited `SSH_AUTH_SOCK`
- **Agent transcripts and MCP configs**: `.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json` and `~/.claude/projects/**/*.jsonl`, scanned for AWS keys, GitHub tokens, private keys, Anthropic/OpenAI keys and JWTs
- **Workspace**: live `.env` files readable by agent file tools

`--json` emits `{"tool","version":"2","findings":[...],"summary":{...}}` for CI and scripting.

## Run an agent with downscoped credentials

    keyhole exec --aws-role arn:aws:iam::123456789012:role/Dev --k8s-sa dev/agent -- claude

`keyhole exec [--profile readonly|elevated] [--aws-role <arn>] [--k8s-sa <ns/sa>] [--k8s-elevated-sa <ns/sa>] [--duration 1h] [--strict] -- <command...>`

- **Ephemeral session**: credentials live in a mode-0700 `keyhole-*` temp dir that is removed when the command exits (including SIGINT/SIGTERM/SIGHUP). `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `KUBECONFIG`, `GH_CONFIG_DIR`, `CLOUDSDK_CONFIG` and `KEYHOLE_SESSION_DIR` point into it.
- **AWS**: `--aws-role` is assumed via `aws sts assume-role`. With `--profile readonly` (the default), an inline session policy limits the session to `Describe*`/`Get*`/`List*` and explicitly denies secret-bearing reads such as `secretsmanager:GetSecretValue` and `ssm:GetParameter*`. Without `--aws-role` the child gets **no** AWS access: ambient key/profile/container env vars are stripped and IMDS is disabled.
- **Kubernetes**: `--k8s-sa ns/sa` mints a short-lived token (`kubectl create token`) into a standalone single-context kubeconfig. Without it, the kubeconfig is stripped to the current context only, or is empty with `--strict`.
- **Filesystem isolation**: `~/.aws`, `~/.kube`, `~/.ssh`, `~/.config/gcloud`, `~/.config/gh` (plus any custom paths named by the ambient env) are hidden with `sandbox-exec` on macOS and `bwrap` on Linux. On Windows only the env-level protections apply; keyhole prints a warning saying so. `--strict` refuses to run without an OS sandbox.
- **JIT elevation**: from inside the session, `keyhole elevate --reason "..." [--duration 10m]` or the `request_elevation` tool of the `keyhole mcp` stdio server asks the user `[y/N]` on the terminal. On approval, keyhole swaps the credential files in place, and swaps them back when the window closes.

MCP config for the agent (e.g. `.mcp.json`):

    {"mcpServers": {"keyhole": {"command": "keyhole", "args": ["mcp"]}}}
