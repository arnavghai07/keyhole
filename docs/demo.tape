# README demo. From the repo root, on Linux (or WSL2) with bubblewrap installed:
#
#   go build -o dist/keyhole . && PATH="$PWD/dist:$PATH" vhs docs/demo.tape
#
# Everything recorded is synthetic. The hidden setup builds a throwaway $HOME in
# /tmp and starts a shell with an empty environment (env -i) inside it, so the
# real home directory and credentials are never read. If any setup step fails the
# shell exits and the Wait below times out, instead of recording the real $HOME.
# The throwaway $HOME is deleted when the recording ends.

Output docs/demo.gif

Require keyhole
Require bwrap
Require ssh-keygen

Set Shell "bash"
# Wide enough that the longest audit and doctor lines do not wrap.
Set Width 1240
Set Height 620
Set FontSize 16
Set LetterSpacing 0
Set Padding 20
Set Theme "Catppuccin Mocha"
Set Framerate 30
Set TypingSpeed 40ms

# ---- hidden setup: throwaway home with dummy secrets ----
Hide
Type@2ms `set -e; D=$(mktemp -d /tmp/demo-XXXX); trap 'rm -rf "$D"' EXIT` Enter
Type@2ms `mkdir -p $D/bin $D/app $D/.ssh $D/.claude/projects/app` Enter
Type@2ms `cp "$(command -v keyhole)" $D/bin/keyhole` Enter
# Stand-ins for the cloud CLIs, so the recording does not depend on what is
# installed. exec runs `kubectl config view`; {} means no contexts configured.
Type@2ms `for c in aws kubectl; do printf '#!/bin/sh\necho {}\n' > $D/bin/$c; chmod +x $D/bin/$c; done` Enter
Type@2ms `ssh-keygen -q -t ed25519 -N '' -C demo -f $D/.ssh/id_ed25519` Enter
# AWS's documentation example key, and a token that is obviously not real.
Type@2ms `K=AKIAIOSFODNN7EXAMPLE; T=ghp_$(printf 'demo%.0s' 1 2 3 4 5 6 7 8 9)` Enter
Type@2ms `printf '{"text":"export GH_TOKEN=%s"}\n' $T > $D/.claude/projects/app/session.jsonl` Enter
Type@2ms `echo 'DEBUG=1' > $D/app/.env` Enter
Type@2ms `printf '%s\n' 'PS1="\[\e[1;32m\]\$\[\e[0m\] "' 'echo ready-$((40+2))' > $D/.demorc` Enter
Type@2ms `cd $D/app; env -i HOME=$D PATH=$D/bin:/usr/bin:/bin TERM=$TERM LANG=C.UTF-8 AWS_ACCESS_KEY_ID=$K AWS_SECRET_ACCESS_KEY=dummy GH_TOKEN=$T bash --noprofile --rcfile $D/.demorc -i; exit` Enter
Wait+Screen /ready-42/
Type@2ms "clear" Enter
Sleep 300ms
Show

# ---- beat 1: what an agent inherits today ----
Type "keyhole audit" Enter
Wait+Screen /Total exposures/
Sleep 3.4s

# ---- beat 2: pre-flight check ----
Hide
Type@2ms "clear" Enter
Sleep 300ms
Show
Type "keyhole doctor" Enter
Wait+Screen /Summary:/
Sleep 3.2s

# ---- beat 3: same shell, sandboxed command ----
Hide
Type@2ms "clear" Enter
Sleep 300ms
Show
Type `keyhole exec -- sh -c 'echo "aws=$AWS_ACCESS_KEY_ID gh=$GH_TOKEN"; cat ~/.ssh/id_ed25519'` Enter
Wait+Screen /No such file/
Sleep 3.2s

# ---- hidden cleanup: leaving the inner shell triggers the EXIT trap ----
Hide
Type@2ms "exit" Enter
Sleep 500ms
