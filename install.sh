#!/usr/bin/env bash
# install.sh: copy the configs into ~/.config/nono and ~/.claude/hooks.
# Existing files are left alone unless you pass --force (then a .bak copy is kept).
set -euo pipefail

FORCE=0; [ "${1:-}" = "--force" ] && FORCE=1
SRC="$(cd "$(dirname "$0")" && pwd)"
N="$HOME/.config/nono"
H="$HOME/.claude/hooks"

for bin in nono jq python3 aws; do
  command -v "$bin" >/dev/null || echo "warning: '$bin' not found in PATH"
done
command -v kubectl >/dev/null || echo "note: kubectl not found (only needed for cs-ops)"

put() { # put <src> <dst> <mode>
  local s="$SRC/$1" d="$2" m="$3"
  mkdir -p "$(dirname "$d")"
  if [ -e "$d" ] && [ $FORCE = 0 ]; then
    if cmp -s "$s" "$d"; then echo "same     $d"; else echo "SKIPPED  $d (exists; use --force)"; fi
    return
  fi
  [ -e "$d" ] && cp -p "$d" "$d.bak"
  install -m "$m" "$s" "$d"; echo "written  $d"
}

mkdir -p "$N/approval" "$N/kube" && chmod 700 "$N/approval" "$N/kube"
put profiles/claude-safe.json              "$N/profiles/claude-safe.json"            644
put profiles/claude-aws-env.json           "$N/profiles/claude-aws-env.json"         644
put generators/gen-claude-aws-profile.py   "$N/gen-claude-aws-profile.py"            755
put generators/gen-claude-kube-profile.py  "$N/gen-claude-kube-profile.py"           755
put kube/eks-token.sh                      "$N/kube/eks-token.sh"                    700
put approval/nono-approval-dialog.py       "$N/approval/nono-approval-dialog.py"     700
put shell/nono-claude.zsh                  "$N/nono-claude.zsh"                      644
put hooks/nono-context.sh                  "$H/nono-context.sh"                      755

cat <<EOF

Next steps:
  1. nono pull nolabs-ai/claude                     # base profile + plugin the configs extend
  2. echo 'source ~/.config/nono/nono-claude.zsh' >> ~/.zshrc && source ~/.zshrc
     Defaults: AWS profile 'dev', kube context 'dev'. Override per launch with NONO_AWS_PROFILE /
     NONO_KUBE_CONTEXTS, or set NONO_CLAUDE_DEFAULT_AWS_PROFILE / NONO_CLAUDE_DEFAULT_KUBE_CONTEXTS
     before the 'source' line.
  3. Merge claude/settings.hooks.json into ~/.claude/settings.json (keep your existing hooks), e.g.:
       cp ~/.claude/settings.json ~/.claude/settings.json.bak
       jq -s '.[0] * {hooks: ((.[0].hooks // {}) as \$a | .[1].hooks | with_entries(.value = ((\$a[.key] // []) + .value)))}' \\
         ~/.claude/settings.json "$SRC/claude/settings.hooks.json" > /tmp/s.json && mv /tmp/s.json ~/.claude/settings.json
  4. Check isolation: see tools/probe.sh, then try:  cs  /  cs-aws  /  cs-ops
EOF
