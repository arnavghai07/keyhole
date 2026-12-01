# keyhole (PoC)

Zero-dependency local auditor for AI coding agent credential and secret exposure (Claude Code, Cursor, Codex).

## Quick Check

    go run github.com/arnavghai07/keyhole@latest audit

Checks what an AI coding agent inherits in your local environment:
- **AWS**: Active STS caller identity and admin/root roles in ~/.aws
- **Kubernetes**: Active ~/.kube/config context and cluster-admin (*/*) permissions
- **GitHub CLI**: Active gh OAuth scopes (repo, delete_repo, admin:org)
- **Agent Cache**: Plaintext tokens/keys cached inside ~/.claude and ~/.cursor transcripts/settings
- **Workspace**: Live .env files readable by agent file tools
