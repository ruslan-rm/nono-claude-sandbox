# nono-claude.zsh: launch Claude Code inside a nono sandbox (macOS, zsh).
# Source it from ~/.zshrc:   source ~/.config/nono/nono-claude.zsh
#
#   cs          Claude in the sandbox: current project only; no ~/.aws, ~/.ssh, ~/.kube, no AWS_*/*_TOKEN env
#   cs-aws      + read-only AWS via nono's SigV4 proxy (the agent only sees placeholder keys)
#   cs-aws-env  + short-lived AWS keys in env (agent sees temp keys, never the SSO session)
#   cs-ops      AWS read-only + kubectl via nono's proxy: reads free, writes/exec need a click
#
# Settings (env vars, per launch):
#   NONO_AWS_PROFILE=stage            AWS SSO profile used for signing (default: dev; "none" = no AWS)
#   NONO_KUBE_CONTEXTS=dev,stage      kube contexts exposed to the agent (default: dev)
#   NONO_KUBE_WRITE=deny              no approval dialogs: writes/exec are simply denied (default: approve)
#
# Any extra args go to `claude`, e.g. `cs-ops --continue` to resume the conversation after relaunching
# with a different set of permissions.

: "${NONO_CLAUDE_DEFAULT_AWS_PROFILE:=dev}"
: "${NONO_CLAUDE_DEFAULT_KUBE_CONTEXTS:=dev}"

cs() { nono run --profile claude-safe --allow-cwd -- claude "$@"; }

_nono_aws_login() {
  aws sts get-caller-identity --profile "$1" >/dev/null 2>&1 || aws sso login --profile "$1"
}

# creates ~/.config/nono/profiles/claude-aws-<profile>.json if missing
_nono_aws_profile_ensure() {
  local ap="$1" region file="$HOME/.config/nono/profiles/claude-aws-$1.json"
  [[ -f "$file" ]] && return 0
  region="$(aws configure get region --profile "$ap")"; region="${region:-us-east-1}"
  python3 -I ~/.config/nono/gen-claude-aws-profile.py "$ap" "$region" "$file" "claude-aws-$ap"
}

cs-aws() {
  local ap="${NONO_AWS_PROFILE:-$NONO_CLAUDE_DEFAULT_AWS_PROFILE}"
  _nono_aws_profile_ensure "$ap" || return
  _nono_aws_login "$ap" || return
  nono run --profile "claude-aws-$ap" --allow-cwd -- claude "$@"
}

cs-aws-env() {
  local ap="${NONO_AWS_PROFILE:-$NONO_CLAUDE_DEFAULT_AWS_PROFILE}"
  _nono_aws_login "$ap" || return
  (
    eval "$(aws configure export-credentials --profile "$ap" --format env)" || exit 1
    export AWS_REGION="$(aws configure get region --profile "$ap")" SBX_NONO_AWS_PROFILE="$ap"
    nono run --profile claude-aws-env --allow-cwd -- claude "$@"
  )
}

_nono_sock_alive() {
  python3 -I -c 'import socket,sys; c=socket.socket(socket.AF_UNIX); c.settimeout(1); c.connect(sys.argv[1])' "$1" 2>/dev/null
}

# approval dialog helper (nono webhook backend on a unix socket, runs on the host)
_nono_approval_helper() {
  local d="$HOME/.config/nono/approval" s="$HOME/.config/nono/approval/approval.sock" i
  _nono_sock_alive "$s" && return 0
  nohup python3 -I "$d/nono-approval-dialog.py" >>"$d/helper.log" 2>&1 &!
  for i in {1..30}; do sleep 0.1; _nono_sock_alive "$s" && return 0; done
  echo "nono approval helper did not start (see $d/helper.log)" >&2; return 1
}

cs-ops() {
  local ctxs="${NONO_KUBE_CONTEXTS:-$NONO_CLAUDE_DEFAULT_KUBE_CONTEXTS}" base="claude-safe"
  local ap="${NONO_AWS_PROFILE:-$NONO_CLAUDE_DEFAULT_AWS_PROFILE}" mode="${NONO_KUBE_WRITE:-approve}"
  if [[ "$ap" != none ]]; then
    base="claude-aws-$ap"
    _nono_aws_profile_ensure "$ap" || return
    _nono_aws_login "$ap" || return
  fi
  [[ "$mode" == approve ]] && { _nono_approval_helper || return; }
  local name="claude-kube-$(printf %s "$ctxs|$base|$mode" | shasum | cut -c1-8)"
  local sess="$HOME/.cache/claude/nono-kube/s-$$-$RANDOM" out caps map p rc
  out="$(NONO_KUBE_WRITE="$mode" python3 -I ~/.config/nono/gen-claude-kube-profile.py "$ctxs" "$base" "$name" "$sess")" || return
  caps="$(sed -n 's/^CAPTURE_PROFILES=//p' <<<"$out")"; map="$(sed -n 's/^TOKEN_VARS=//p' <<<"$out")"
  # SSO login for every AWS profile the kube contexts use for their EKS tokens
  for p in ${=caps}; do _nono_aws_login "$p" || { rm -rf "$sess"; return 1; }; done
  # inside the sandbox: copy nono's intercept CA + write phantom tokens to the files the kubeconfig points at
  KUBECONFIG="$sess/kubeconfig.yaml" SBX_KUBE_DIR="$sess" SBX_KUBE_TOKEN_MAP="$map" \
    nono run --profile "$name" --allow-cwd -- /bin/bash -c '
      umask 077; cp "$SSL_CERT_FILE" "$SBX_KUBE_DIR/proxy-ca.pem" || exit 1
      for kv in $SBX_KUBE_TOKEN_MAP; do v="${kv%%=*}"; printf %s "${!v}" > "${kv#*=}"; done
      exec claude "$@"' _ "$@"
  rc=$?; rm -rf "$sess"; return $rc
}
cs-kube() { cs-ops "$@"; }
