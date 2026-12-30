#!/usr/bin/env bash
# End-to-end check of `keyhole exec` under a real macOS Seatbelt
# (sandbox-exec) sandbox, with a throwaway $HOME.
# Usage: macos-seatbelt-e2e.sh /path/to/keyhole
set -euo pipefail

KEYHOLE=${1:?usage: $0 /path/to/keyhole}
CANARY=keyhole-ci-canary-secret
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

TMP=$(mktemp -d "${RUNNER_TEMP:-/tmp}/keyhole-e2e.XXXXXX")
# Directories directly under /tmp (-> /private/tmp). Not named kh-*, so
# `keyhole approve` never mistakes them for sessions.
KUBE_TARGET=$(mktemp -d /tmp/khci-kube.XXXXXX)
MISSING_PARENT=$(mktemp -d /tmp/khci-missing.XXXXXX)
trap 'rm -rf "$TMP" "$KUBE_TARGET" "$MISSING_PARENT"' EXIT

export HOME="$TMP/home"
mkdir -p "$HOME" "$TMP/work"
cd "$TMP/work"
ERR="$TMP/stderr"

kexec() { "$KEYHOLE" exec --strict -- "$@" 2>"$ERR"; }
show() { echo "--- keyhole stderr ---"; cat "$ERR"; echo "----------------------"; }
expect_seatbelt() { grep -q "sandbox:   seatbelt" "$ERR" || { show; fail "keyhole exec did not use Seatbelt"; }; }
# A Seatbelt denial surfaces as EPERM in the child's stderr.
expect_denied() { expect_seatbelt; grep -qi "operation not permitted" "$ERR" || { show; fail "$1 failed, but not with a Seatbelt denial (EPERM)"; }; }

# 1. Existing ~/.aws/credentials is denied. ---------------------------------
mkdir -p "$HOME/.aws"
printf '[default]\naws_secret_access_key = %s\n' "$CANARY" >"$HOME/.aws/credentials"
if kexec cat "$HOME/.aws/credentials" >"$TMP/out"; then fail "cat ~/.aws/credentials succeeded"; fi
expect_denied "cat ~/.aws/credentials"
if grep -q "$CANARY" "$TMP/out"; then fail "credential contents leaked"; fi
pass "~/.aws/credentials is denied by sandbox-exec"

printf '//registry.npmjs.org/:_authToken=%s\n' "$CANARY" >"$HOME/.npmrc"
printf 'https://octo:%s@github.com\n' "$CANARY" >"$HOME/.git-credentials"
for p in .npmrc .git-credentials; do
	if kexec cat "$HOME/$p" >"$TMP/out"; then fail "cat ~/$p succeeded"; fi
	expect_denied "cat ~/$p"
	if grep -q "$CANARY" "$TMP/out"; then fail "~/$p contents leaked"; fi
	if kexec sh -c 'echo pwn > "$1"' sh "$HOME/$p"; then fail "writing ~/$p succeeded"; fi
	expect_denied "writing ~/$p"
done
pass "~/.npmrc and ~/.git-credentials are denied by sandbox-exec"

# 2. Symlinked ~/.kube -> /tmp/... (really /private/tmp/...) is denied. -----
printf 'apiVersion: v1\n# %s\n' "$CANARY" >"$KUBE_TARGET/config"
ln -s "$KUBE_TARGET" "$HOME/.kube"
REAL_KUBE=$(cd "$KUBE_TARGET" && pwd -P)
case "$REAL_KUBE" in /private/tmp/*) ;; *) fail "expected /tmp to resolve through /private/tmp, got $REAL_KUBE" ;; esac
if kexec ls "$HOME/.kube" >"$TMP/out"; then fail "ls ~/.kube succeeded"; fi
expect_denied "ls ~/.kube"
for p in "$HOME/.kube/config" "$KUBE_TARGET/config" "$REAL_KUBE/config"; do
	if kexec cat "$p" >"$TMP/out"; then fail "cat $p succeeded"; fi
	expect_denied "cat $p"
	if grep -q "$CANARY" "$TMP/out"; then fail "kubeconfig contents leaked via $p"; fi
done
pass "symlinked ~/.kube is denied through both /tmp and /private/tmp"

# Non-existent KUBECONFIG under /tmp: realPaths() must resolve the longest
# existing parent (/tmp -> /private/tmp) and re-append the missing rest.
KC="$MISSING_PARENT/sub/config"
export KUBECONFIG="$KC"
profile=$(kexec sh -c 'cat "$KEYHOLE_SESSION_DIR/seatbelt.sb"') || { show; fail "could not read the session's Seatbelt profile"; }
grep -qF "(subpath \"/private$KC\")" <<<"$profile" || { echo "$profile"; fail "profile lacks the resolved path /private$KC"; }
for p in "$KC" "/private$KC"; do
	if kexec sh -c 'mkdir -p "$(dirname "$1")" && echo pwn > "$1"' sh "$p"; then fail "creating $p succeeded"; fi
	expect_denied "creating $p"
	[ ! -e "$KC" ] || fail "$KC was created on the host"
done
unset KUBECONFIG
pass "non-existent path under /tmp is resolved via /private/tmp and denied"

# 3. Session socket and offline audit. --------------------------------------
check_socket='
case "$KEYHOLE_SESSION_DIR" in /tmp/kh-*) ;; *) echo "session dir $KEYHOLE_SESSION_DIR is not under /tmp/kh-*"; exit 3 ;; esac
sock="$KEYHOLE_SESSION_DIR/elevate.sock"
test -S "$sock" || { echo "$sock is not a socket"; exit 4; }
[ ${#sock} -lt 104 ] || { echo "$sock is ${#sock} bytes"; exit 5; }
echo "socket ok: $sock (${#sock} bytes)"'
kexec sh -c "$check_socket" || { show; fail "session socket check failed"; }
if grep -q "unavailable (" "$ERR"; then show; fail "elevation socket reported unavailable"; fi
pass "elevate.sock is created under /tmp/kh-* within the sun_path limit"

sandbox-exec -p '(version 1) (allow default) (deny network*)' \
	"$KEYHOLE" audit --json >"$TMP/audit.json" || fail "keyhole audit --json exited non-zero"
python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "$TMP/audit.json" || fail "audit output is not valid JSON"
if grep -q "$CANARY" "$TMP/audit.json"; then fail "audit report contains a raw secret"; fi
pass "keyhole audit --json runs offline and emits valid JSON"

echo "All macOS Seatbelt checks passed."
