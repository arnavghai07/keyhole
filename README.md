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
