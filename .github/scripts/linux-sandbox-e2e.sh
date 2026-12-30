#!/usr/bin/env bash
# End-to-end check of `keyhole exec` under a real bubblewrap sandbox, with a
# throwaway $HOME. Usage: linux-sandbox-e2e.sh /path/to/keyhole
set -euo pipefail

KEYHOLE=${1:?usage: $0 /path/to/keyhole}
CANARY=keyhole-ci-canary-secret
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

TMP=$(mktemp -d "${RUNNER_TEMP:-/tmp}/keyhole-e2e.XXXXXX")
export HOME="$TMP/home"
mkdir -p "$HOME" "$TMP/work"
cd "$TMP/work"
ERR="$TMP/stderr"

# --strict: fail instead of silently running unsandboxed if bwrap is broken.
kexec() { "$KEYHOLE" exec --strict -- "$@" 2>"$ERR"; }
show() { echo "--- keyhole stderr ---"; cat "$ERR"; echo "----------------------"; }
expect_bwrap() { grep -q "sandbox:   bwrap" "$ERR" || { show; fail "keyhole exec did not use bwrap"; }; }

write_creds() {
	mkdir -p "$HOME/.aws"
	printf '[default]\naws_access_key_id = AKIAKEYHOLECI0000001\naws_secret_access_key = %s\n' "$CANARY" >"$HOME/.aws/credentials"
}

# 1. Existing ~/.aws: contents hidden, directory read-only. -----------------
write_creds
listing=$(kexec ls -la "$HOME/.aws") || { show; fail "ls -la ~/.aws failed inside keyhole exec"; }
expect_bwrap
echo "$listing"
if grep -q credentials <<<"$listing"; then fail "~/.aws/credentials is visible inside the sandbox"; fi
pass "~/.aws/credentials is hidden"

if kexec cat "$HOME/.aws/credentials" >"$TMP/out"; then fail "cat ~/.aws/credentials succeeded"; fi
expect_bwrap
if grep -q "$CANARY" "$TMP/out"; then fail "credential contents leaked"; fi
pass "~/.aws/credentials is unreadable"

if kexec touch "$HOME/.aws/pwn"; then fail "touch ~/.aws/pwn succeeded inside the sandbox"; fi
expect_bwrap
grep -qi "read-only file system" "$ERR" || { show; fail "touch failed, but not with EROFS"; }
[ ! -e "$HOME/.aws/pwn" ] || fail "~/.aws/pwn was created on the host"
pass "~/.aws is mounted read-only"

# 2. Missing ~/.aws: a read-only placeholder blocks creation, then goes away.
rm -rf "$HOME/.aws"
# The placeholder itself already exists inside the sandbox (so a bare
# `mkdir -p ~/.aws` is a no-op); anything created in it must fail.
if kexec sh -c 'test -d "$1" && mkdir -p "$1/sso"' sh "$HOME/.aws"; then fail "mkdir -p ~/.aws/sso succeeded"; fi
grep -qi "read-only file system" "$ERR" || { show; fail "mkdir failed, but not with EROFS"; }
if kexec sh -c 'echo "credential_process = /tmp/evil" > "$1"' sh "$HOME/.aws/config"; then fail "writing ~/.aws/config succeeded"; fi
grep -qi "read-only file system" "$ERR" || { show; fail "write failed, but not with EROFS"; }
for p in .aws .kube .ssh .config .npmrc .git-credentials; do
	[ ! -e "$HOME/$p" ] || fail "placeholder ~/$p was left behind on the host"
done
pass "missing ~/.aws cannot be created and placeholders are cleaned up"

# 3. Credential files: masked when present, not creatable when missing. ------
for p in .npmrc .git-credentials; do
	if kexec sh -c 'echo pwn > "$1"' sh "$HOME/$p"; then fail "creating ~/$p succeeded"; fi
	expect_bwrap
	[ ! -e "$HOME/$p" ] || fail "~/$p was left behind on the host"
done
write_files() {
	printf '//registry.npmjs.org/:_authToken=%s\n' "$CANARY" >"$HOME/.npmrc"
	printf 'https://octo:%s@github.com\n' "$CANARY" >"$HOME/.git-credentials"
}
write_files
for p in .npmrc .git-credentials; do
	kexec sh -c 'cat "$1"; echo pwn > "$1"; rm -f "$1"; mv "$1" "$1.bak"' sh "$HOME/$p" >"$TMP/out" || true
	expect_bwrap
	if grep -q "$CANARY" "$TMP/out"; then fail "~/$p contents leaked"; fi
	grep -q "$CANARY" "$HOME/$p" || fail "~/$p was modified on the host"
done
pass "~/.npmrc and ~/.git-credentials are hidden and protected"

# 4. keyhole audit --json, with networking unshared. ------------------------
write_creds
bwrap --die-with-parent --unshare-net --bind / / --dev /dev --proc /proc -- \
	"$KEYHOLE" audit --json >"$TMP/audit.json" || fail "keyhole audit --json exited non-zero"
python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "$TMP/audit.json" || fail "audit output is not valid JSON"
grep -q '"npm:registry.npmjs.org"' "$TMP/audit.json" || fail "audit did not report ~/.npmrc"
grep -q '"git:github.com"' "$TMP/audit.json" || fail "audit did not report ~/.git-credentials"
if grep -q "$CANARY" "$TMP/audit.json"; then fail "audit report contains a raw secret"; fi
pass "keyhole audit --json runs offline and emits valid JSON"

rm -rf "$TMP"
echo "All Linux sandbox checks passed."
