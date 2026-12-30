# keyhole

[![CI](https://github.com/arnavghai07/keyhole/actions/workflows/ci.yml/badge.svg)](https://github.com/arnavghai07/keyhole/actions/workflows/ci.yml)

Zero-dependency CLI that audits the credentials and secrets AI coding agents (Claude Code, Cursor, Codex) inherit from your machine, and runs them in an OS sandbox with short-lived, read-only credentials.

![Terminal demo: keyhole audit lists exposed credentials with values masked, keyhole doctor checks the sandbox, and a command run with keyhole exec sees no AWS key, GitHub token or SSH key](docs/demo.gif)

## Installation

**1. With Go** (1.27+):

    go install github.com/arnavghai07/keyhole@v0.1.0

**2. Prebuilt binaries:** download a static binary for Linux, macOS or Windows (amd64 / arm64) from [GitHub Releases](https://github.com/arnavghai07/keyhole/releases), check it against `checksums.txt`, and put `keyhole` on your `PATH`:

    tar -xzf keyhole_0.1.0_linux_amd64.tar.gz    # or keyhole_0.1.0_macos_arm64.tar.gz, keyhole_0.1.0_windows_amd64.zip
    sudo install keyhole /usr/local/bin/
    keyhole version

**3. Quickstart:**

    keyhole doctor                 # is the sandbox backend usable? which credentials are exposed?
    keyhole init --claude          # write .keyhole.json and register keyhole mcp with Claude Code
    keyhole exec -- claude         # run the agent sandboxed, with downscoped credentials

## How it works

    host                                         keyhole exec -- claude
    +-----------------------------+              +---------------------------------------------+
    | credential store            |   hidden     | OS sandbox (bwrap on Linux,                 |
    |   ~/.aws   ~/.kube   ~/.ssh |----- X ----->|             sandbox-exec on macOS)          |
    |   ~/.config/gcloud, gh      |              |                                             |
    +-----------------------------+              |   agent (claude, cursor, codex, ...)        |
                 |                               |     env: AWS_*/KUBECONFIG -> session dir    |
                 | sts assume-role (read-only)   |     ambient credential env vars stripped    |
                 | kubectl create token          |                                             |
                 v                               |   kh-* session dir (0700, removed on exit)  |
    +-----------------------------+   inject     |     short-lived STS creds   (readonly)      |
    | keyhole (outside sandbox)   |------------->|     short-lived K8s SA token (--k8s-sa)     |
    |  - mints credentials        |              +---------------------------------------------+
    |  - holds elevation socket   |<-------------  keyhole elevate / MCP request_elevation
    +-----------------------------+                (asks; cannot approve itself)
                 ^
                 | out-of-band: [y/N] prompt or, from a second terminal,
                 |   keyhole approve <code>
               user  --> swaps in elevated creds for the window, then swaps back

## Quick Check

    keyhole audit
    keyhole audit --json [workspace-dir]

keyhole only reads files and environment variables. It never runs external CLIs, never touches the network, and never prints a raw secret: every value is masked (e.g. `AKIA****WXYZ`).

Checks what an AI coding agent inherits in your local environment:
- **AWS**: `AWS_ACCESS_KEY_ID` (static `AKIA` vs temporary `ASIA` keys) and `AWS_PROFILE`, even without `~/.aws`; every profile in the credentials and config files (respects `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE`), including static keys, assumable admin roles, SSO and `credential_process`
- **Kubernetes**: every context across all `$KUBECONFIG` files (or `~/.kube/config`) that points at a non-local cluster. The current context is HIGH. Inactive contexts are MEDIUM, because an agent can still reach them with `kubectl --context <name>`
- **GitHub**: `GH_TOKEN` / `GITHUB_TOKEN` and gh CLI `hosts.yml` tokens
- **GCP**: Application Default Credentials (`application_default_credentials.json`, `GOOGLE_APPLICATION_CREDENTIALS`)
- **SSH**: private keys in `~/.ssh` (unencrypted keys are HIGH) and an inherited `SSH_AUTH_SOCK`
- **npm**: `_authToken`, `_auth` and `_password` entries in `~/.npmrc`. A `${NPM_TOKEN}`-style reference is LOW, since the file holds no secret
- **Git**: `http(s)://user:token@host` entries in `~/.git-credentials`, reported by host
- **Agent transcripts and MCP configs**: `.mcp.json`, `~/.claude.json`, `~/.cursor/mcp.json` and `~/.claude/projects/**/*.jsonl`, scanned for AWS keys, GitHub tokens, private keys, Anthropic/OpenAI keys and JWTs
- **Workspace**: live `.env` files readable by agent file tools

`--json` emits `{"tool","version":"2","findings":[...],"summary":{...}}` for CI and scripting.

## Pre-flight check

    keyhole doctor [--json]

Prints `[OK]` / `[WARN]` / `[FAIL]` lines with a fix for each problem, and exits 1 if any check fails:
- **Sandbox backend**: on Linux, `bwrap` is installed and can create unprivileged user namespaces (`bwrap --ro-bind / / true`). On Ubuntu 24.04+ it prints the AppArmor profile that fixes the userns restriction. On macOS, `sandbox-exec` works and `/tmp` is writable for `kh-*` session sockets. On Windows it says that filesystem masking is unavailable (env/credential scoping only).
- **Terminal**: inside tmux or GNU screen (`TMUX` / `STY`), approve elevation from another terminal with `keyhole approve <code>` instead of the inline prompt.
- **Ambient credentials**: whether `~/.aws/credentials`, `~/.kube/config`, `~/.ssh/id_*`, `~/.config/gcloud` and the gh CLI `hosts.yml` (same locations as `keyhole audit`, including `GH_CONFIG_DIR`, `XDG_CONFIG_HOME` and `%APPDATA%\GitHub CLI`) exist (never their contents), and whether the `aws` and `kubectl` CLIs are installed.
- **Config**: which `.keyhole.json` is loaded, or why it is invalid.

`--json` emits `{"tool","version":"1","os","arch","checks":[{"id","category","status","title","detail","fix"}],"summary":{"ok","warn","fail"}}`.

## Run an agent with downscoped credentials

    keyhole exec --aws-role arn:aws:iam::123456789012:role/Dev --k8s-sa dev/agent -- claude

`keyhole exec [--profile readonly|elevated] [--aws-role <arn>] [--k8s-sa <ns/sa>] [--k8s-elevated-sa <ns/sa>] [--kube-context <ctx>] [--duration 1h] [--strict] [--no-config] -- <command...>`

- **Ephemeral session**: credentials live in a mode-0700 `kh-*` dir (under `/tmp` on Unix, so the elevation socket stays within macOS's 104-byte `AF_UNIX` path limit) that is removed when the command exits (including SIGINT/SIGTERM/SIGHUP). `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `KUBECONFIG`, `GH_CONFIG_DIR`, `CLOUDSDK_CONFIG` and `KEYHOLE_SESSION_DIR` point into it.
- **AWS**: `--aws-role` is assumed via `aws sts assume-role`. With `--profile readonly` (the default), an inline session policy limits the session to `Describe*`/`Get*`/`List*` and explicitly denies secret-bearing reads such as `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, Lambda function configuration (environment variables), ECS task definitions, EC2 console output and S3 object contents (`s3:GetObject*` data, not bucket metadata). Without `--aws-role` the child gets **no** AWS access: ambient key/profile/container env vars are stripped and IMDS is disabled.
- **Kubernetes**: `--kube-context <ctx>` picks a context other than the current one. `--k8s-sa ns/sa` mints a short-lived token (`kubectl create token`) into a standalone single-context kubeconfig. Without it, the kubeconfig is stripped to the current context only, or is empty with `--strict`.
- **Filesystem isolation**: `~/.aws`, `~/.kube`, `~/.ssh`, `~/.config/gcloud`, `~/.config/gh`, `~/.npmrc`, `~/.git-credentials` (plus any custom paths named by the ambient env) are hidden with `sandbox-exec` on macOS and `bwrap` on Linux, both by their own path and by their symlink-resolved real path (dotfiles repos, `/tmp` → `/private/tmp`). Stores that do not exist yet are covered too, so the agent cannot plant e.g. `~/.aws/config` with a `credential_process` for your next unsandboxed session (on Linux keyhole creates an empty placeholder mount point and removes it on exit). On Windows only the env-level protections apply; keyhole prints a warning saying so. `--strict` refuses to run without an OS sandbox.
- **Hidden files**: `~/.npmrc` is hidden as a whole, so non-secret settings in it (a private `registry=`, scopes, proxies) do not apply inside the session either; put those in the project's `.npmrc`. On Linux a single file is masked by a bind mount, and that mask is lost if a process outside the sandbox replaces the file by renaming a new one over it. `git credential-store` does this whenever it saves a login, so avoid HTTPS git operations that use it in other terminals while a session runs. Hidden directories are not affected, nor is macOS.
- **Linux terminal handling**: bwrap runs without `--new-session`, so TUIs keep `/dev/tty` and Ctrl-C reaches the agent instead of killing the sandbox. A seccomp filter blocks `TIOCSTI`/`TIOCLINUX` keystroke injection instead. If bwrap cannot create namespaces, keyhole says so before starting the agent. On Ubuntu 24.04+ that usually means unprivileged user namespaces are restricted by AppArmor; allow them for bwrap with a profile such as `/etc/apparmor.d/bwrap`, then `sudo systemctl reload apparmor`:

      abi <abi/4.0>,
      include <tunables/global>
      profile bwrap /usr/bin/bwrap flags=(unconfined) {
        userns,
        include if exists <local/bwrap>
      }

- **JIT elevation**: from inside the session, `keyhole elevate --reason "..." [--duration 10m]` or the `request_elevation` tool of the `keyhole mcp` stdio server asks the user `[y/N]` on the terminal. While the prompt is open the agent's process group is stopped (SIGSTOP/SIGCONT), so a raw-mode TUI cannot swallow the keystroke or scramble the terminal; Ctrl-Z/`fg` keep working. The prompt also shows a one-time code for `keyhole approve [--session <dir>] <code>` from a second terminal. On approval, keyhole swaps the credential files in place, and swaps them back when the window closes.

**Security boundary.** Reverting the credential files stops a cooperative agent from using elevated access after the window. It does not revoke anything: an adversarial or prompt-injected agent that copies a minted STS session or Kubernetes token while it is active can keep using it until the credential's own TTL expires (STS sessions last at least 15 minutes). That is inherent to swapping credential files; only a live signing or egress proxy could cut access off immediately. Likewise, an agent that can drive your terminal emulator or multiplexer (e.g. `tmux send-keys`, `tmux capture-pane`) can answer the prompt itself; run agents outside a multiplexer they can reach if that matters to you.

MCP config for the agent (e.g. `.mcp.json`):

    {"mcpServers": {"keyhole": {"command": "keyhole", "args": ["mcp"]}}}

## Configuration

    keyhole init [--aws-role <arn>] [--kube-context <ctx>] [--duration 1h] [--strict] [--claude] [--force]

`keyhole exec` reads defaults from `.keyhole.json` in the current directory, or else from `~/.config/keyhole/config.json` (`$XDG_CONFIG_HOME/keyhole/config.json`). The files are not merged. Explicit flags always win, and `--no-config` ignores both files.

    {
      "aws_role_arn": "arn:aws:iam::123456789012:role/Dev",
      "aws_session_duration": "1h",
      "kube_context": "dev",
      "extra_deny_paths": [".env", "terraform.tfstate", "~/.config/op"],
      "strict": false
    }

- `aws_role_arn`, `kube_context`, `aws_session_duration` and `strict` are the defaults for `--aws-role`, `--kube-context`, `--duration` and `--strict`. An empty string means unset.
- `extra_deny_paths` adds files or dirs to the paths hidden by bwrap / sandbox-exec. Relative paths resolve against the working directory and `~/` against your home. A path that does not exist when the session starts is skipped, so no placeholder ends up in your repo. The working directory itself is never hidden.
- Unknown keys are an error, so a typo cannot silently drop a setting. Keys that start with `_` are comments.
- The config file that was loaded is shown in the session banner and is hidden from the agent too, so the agent cannot rewrite the defaults of your next session. If a project has no `.keyhole.json`, the agent can still create one, so check the `config:` line when a session starts.

`keyhole init` writes `.keyhole.json` with safe defaults (`extra_deny_paths` covers `.env`, `.env.local` and Terraform state), filled in from any flags you pass. It does not overwrite an existing file unless you pass `--force`. `--claude` registers the MCP server for Claude Code: it adds `mcpServers.keyhole` to `.mcp.json` and `"keyhole"` to `enabledMcpjsonServers` in `.claude/settings.json`, keeping every existing key.
