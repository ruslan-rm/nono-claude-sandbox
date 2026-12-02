#!/usr/bin/env bash
# nono-context.sh: Claude Code hook that tells the agent it runs inside nono, what it may do,
# and why an aws/kubectl call was refused, so it explains the block instead of working around it.
#
# Modes:
#   session  SessionStart: sandbox summary + allowed AWS services/operations + kube contexts
#   bash     PostToolUse / PostToolUseFailure (Bash): recognise nono denials for aws / kubectl
# Only active inside nono (NONO_CAP_FILE set). Profiles pass markers:
#   SBX_NONO_PROFILE, SBX_NONO_AWS_MODE (none|proxy|env), SBX_NONO_AWS_PROFILE,
#   SBX_NONO_KUBE_CONTEXTS, SBX_NONO_KUBE_WRITE (approve|deny)

[ -n "$NONO_CAP_FILE" ] || exit 0
command -v jq >/dev/null 2>&1 || exit 0

MODE="$1"
INPUT="$(cat)"
EVENT="$(printf '%s' "$INPUT" | jq -r '.hook_event_name // empty' 2>/dev/null)"
PROFILE="${SBX_NONO_PROFILE:-unknown}"
AWS_MODE="${SBX_NONO_AWS_MODE:-none}"
AWS_PROF="${SBX_NONO_AWS_PROFILE:-?}"
PROFILE_FILE="$HOME/.config/nono/profiles/$PROFILE.json"
GEN="~/.config/nono/gen-claude-aws-profile.py"

emit() { jq -n --arg ev "$1" --arg ctx "$2" '{hookSpecificOutput:{hookEventName:$ev, additionalContext:$ctx}}'; }

routes_summary() {
  [ -r "$PROFILE_FILE" ] || { echo "  (profile $PROFILE_FILE is not readable)"; return; }
  jq -r '.network.custom_credentials // {} | to_entries[] | select(.value.aws_auth) |
    "  - \(.value.aws_auth.service // .key): " +
    ([.value.endpoint_policy.allow[]? | (.operations // [] | join(",")) as $o |
      "\(.method) \(.path)" + (if $o != "" then " [\($o)]" else "" end)] | unique | join("; "))' \
    "$PROFILE_FILE" 2>/dev/null
}

how_to_extend="How the USER extends AWS access (the agent cannot: generator and profiles are outside the sandbox / read-only):
  1. In $GEN, OUTSIDE the sandbox:
     - new service   -> add to \`routes\`: \"aws-<svc>\": query_json_route(\"<svc>\"),  (Query/JSON APIs: dynamodb, sqs, sns, ecr, eks, ssm...)
                        or rest_get_only(\"https://<svc>.*.amazonaws.com\", \"<svc>\")  (REST APIs, GET/HEAD only)
     - new operation -> add a glob to READ_OPS (or remove it from DENY_OPS)
  2. rm ~/.config/nono/profiles/claude-aws-$AWS_PROF.json
  3. exit claude and relaunch: NONO_AWS_PROFILE=$AWS_PROF cs-ops --continue
  For a one-off write: cs-aws-env (temporary role keys in env, no nono policy) or do it yourself outside the sandbox."

if [ "$MODE" = "session" ]; then
  case "$AWS_MODE" in
    proxy) aws_text="AWS: via nono's SigV4 proxy. Requests are signed ON THE HOST with SSO profile '$AWS_PROF'. Your env only has a placeholder key (NONOPLACEHOLDER...): this is expected, do not look for real keys, ~/.aws or the SSO cache.
Allowed services/operations (anything else: 403 from the proxy, or 'invalid security token' because there is no route):
$(routes_summary)
Always denied: AssumeRole*, GetSessionToken, GetSecretValue, GetParameter*, Decrypt, Invoke*, GetFunction*, 'Unknown' operations." ;;
    env)   aws_text="AWS: temporary role keys in env (SSO profile '$AWS_PROF'). Permissions = the role's permission set; ~/.aws and the SSO session are not accessible. Keys expire; the user relaunches cs-aws-env." ;;
    *)     aws_text="AWS: not available in this profile (AWS_* env stripped, ~/.aws closed). The user can launch cs-aws / cs-ops (read-only via proxy) or cs-aws-env." ;;
  esac
  if [ -n "$SBX_NONO_KUBE_CONTEXTS" ]; then
    if [ "${SBX_NONO_KUBE_WRITE:-deny}" = approve ]; then
      kube_write="Writes (create/apply/patch/delete/scale/rollout...) are ALLOWED ONLY AFTER HUMAN APPROVAL: the nono proxy shows the user a macOS dialog for each such request (or 'Allow 10 min' per namespace+resource). Before a cluster-changing command, briefly tell the user a dialog will appear and what exactly they are approving; no bulk changes in one go. Server-side dry-run (kubectl ... --dry-run=server, i.e. ?dryRun=All) passes WITHOUT a dialog: validate a change with dry-run first, then apply it for real. Denied or timed-out dialog -> 'Error from server (Forbidden): unknown (...)': that is a human decision, do not retry the same change unless asked. exec / attach / port-forward / kubectl cp do NOT work from the sandbox (nono does not pass WebSocket upgrades on these routes): do not try, give the user the command to run in a normal terminal."
    else
      kube_write="Denied by the proxy: every change (create/apply/patch/delete/scale...), exec, attach, port-forward, proxy."
    fi
    kube_text="
Kubernetes: kubectl via nono's proxy, contexts: $SBX_NONO_KUBE_CONTEXTS. The real EKS token is generated ON THE HOST; you only have a phantom token in KUBE_TOKEN_*, and ~/.kube is closed: this is expected.
Reads (get/describe/logs/top/events, auth can-i) are free. secrets are always denied.
$kube_write
Proxy refusal looks like: 'Error from server (Forbidden): unknown (<verb> <resource>)'. That is nono, NOT cluster RBAC. An RBAC refusal reads 'User \"...\" cannot ...'.
To extend: the user relaunches OUTSIDE the sandbox: NONO_KUBE_CONTEXTS=ctx1,ctx2 cs-ops --continue; policy lives in ~/.config/nono/gen-claude-kube-profile.py (POLICY)."
  else
    kube_text="
Kubernetes: not available (~/.kube closed). For kubectl the user launches cs-ops."
  fi
  emit "SessionStart" "[NONO SANDBOX] You run inside a nono sandbox, profile '$PROFILE'. Write access only to the current project; ~/.aws, ~/.ssh, ~/.kube, shell rc files, .env/*.pem/*.key are closed by the kernel.
$aws_text$kube_text
If an aws/kubectl request fails because of these limits: do not work around it and do not retry the same way. Tell the user what was blocked (service + operation, or verb + resource + context) and give the exact way to extend access.
$how_to_extend"
  exit 0
fi

# ---- bash mode ----
CMD="$(printf '%s' "$INPUT" | jq -r '.tool_input.command // empty' 2>/dev/null)"
OUT="$(printf '%s' "$INPUT" | jq -r '[.tool_response.stdout?, .tool_response.stderr?, (.tool_response|strings?), .error?, (.tool_result|strings?)] | map(select(. != null)) | join("\n")' 2>/dev/null)"

if printf '%s' "$CMD" | grep -qE '(^|[^a-z_-])(kubectl|helm|k9s)[[:space:]]'; then
  kreason=""
  if [ -z "$SBX_NONO_KUBE_CONTEXTS" ] && printf '%s' "$OUT" | grep -qiE 'kube/config|Operation not permitted|connection refused|localhost:8080'; then
    kreason="Kubernetes is intentionally disabled in profile '$PROFILE' (~/.kube closed). The user should launch cs-ops (optionally NONO_KUBE_CONTEXTS=...)."
  elif printf '%s' "$OUT" | grep -qE 'error upgrading connection|unable to upgrade streaming request'; then
    kreason="exec / attach / port-forward / cp cannot work from the sandbox: nono 0.82 does not pass WebSocket/SPDY upgrades on custom_credentials routes (nono logs: 'no matching WebSocket upgrade rule' / 'upgrade requires GET over HTTP/1.1'). No approval dialog is shown and retrying will not help. The user runs such commands in a normal terminal; give them the exact command."
  elif printf '%s' "$OUT" | grep -qE 'Forbidden\): unknown \(|"error":"Forbidden"'; then
    if [ "${SBX_NONO_KUBE_WRITE:-deny}" = approve ]; then kreason="nono's proxy refused the Kubernetes request: either it is secrets (always denied) or the user denied / did not answer the approval dialog for a write or exec. This is NOT cluster RBAC. Do not retry unless the user explicitly asks."; else kreason="nono's proxy blocked the Kubernetes request (read-only: GET allowed; secrets, exec, attach, port-forward, proxy and all changes are denied). This is NOT cluster RBAC."; fi
  elif printf '%s' "$OUT" | grep -qE 'context .* (does not exist|not found)|no context exists'; then
    kreason="This kube context is not in the sandbox kubeconfig. Available: $SBX_NONO_KUBE_CONTEXTS. The user adds others with: NONO_KUBE_CONTEXTS=a,b cs-ops --continue."
  elif printf '%s' "$OUT" | grep -qE 'credential_unavailable|credential_capture_failed|\(50[23]\)|status code 50[23]'; then
    kreason="nono's proxy could not get an EKS token on the host: most likely an expired SSO session. The user runs OUTSIDE the sandbox: aws sso login --profile <the context's profile>."
  fi
  [ -n "$kreason" ] || exit 0
  emit "${EVENT:-PostToolUse}" "[NONO SANDBOX: KUBERNETES] $kreason
Do not work around it (do not look for ~/.kube, other kubeconfigs or tokens): tell the user what was blocked (verb + resource + context) and how to extend:
  - more contexts: NONO_KUBE_CONTEXTS=ctx1,ctx2 cs-ops --continue (outside the sandbox)
  - different policy: ~/.config/nono/gen-claude-kube-profile.py -> POLICY (deny/approve/allow by method+path), then relaunch cs-ops
  - a one-off cluster change: the user does it in a normal terminal."
  exit 0
fi

printf '%s' "$CMD" | grep -qE '(^|[^a-z_-])aws[[:space:]]' || exit 0

reason=""
if printf '%s' "$OUT" | grep -q '"error":"Forbidden"'; then
  reason="nono's proxy refused the request (403 Forbidden): the operation is not allowed by the endpoint_policy of profile '$PROFILE': it is either not in READ_OPS/allow or it is in DENY_OPS."
elif printf '%s' "$OUT" | grep -qE 'credential_unavailable|credential_capture_failed|\(50[23]\)|status code: 50[23]'; then
  reason="nono's proxy could not get credentials on the host: most likely the SSO session of profile '$AWS_PROF' expired. The user runs OUTSIDE the sandbox: aws sso login --profile $AWS_PROF (no claude restart needed)."
elif [ "$AWS_MODE" = "proxy" ] && printf '%s' "$OUT" | grep -qE 'UnrecognizedClientException|InvalidClientTokenId|security token included in the request is invalid|AuthFailure|SignatureDoesNotMatch|InvalidAccessKeyId'; then
  reason="There is no nono proxy route for this AWS service in profile '$PROFILE', so the request went to AWS with the placeholder key and was rejected. The service needs to be added to routes."
elif [ "$AWS_MODE" = "none" ] && printf '%s' "$OUT" | grep -qE 'Unable to locate credentials|could not be found|NoCredentialProviders|ProfileNotFound'; then
  reason="AWS is intentionally disabled in profile '$PROFILE'."
elif [ "$AWS_MODE" = "env" ] && printf '%s' "$OUT" | grep -qE 'ExpiredToken|RequestExpired|AccessDenied|UnauthorizedOperation'; then
  reason="cs-aws-env mode: either the temporary keys expired (ExpiredToken -> relaunch cs-aws-env) or the permission set of '$AWS_PROF' lacks this permission (AccessDenied is IAM, not nono)."
fi
[ -n "$reason" ] || exit 0

emit "${EVENT:-PostToolUse}" "[NONO SANDBOX: AWS DENIED] $reason
nono profile: $PROFILE; AWS mode: $AWS_MODE; SSO profile used for signing: $AWS_PROF.
What to do: do NOT retry and do not look for workarounds (other profiles, ~/.aws, export-credentials will not work). Tell the user which service and which AWS operation (CamelCase, e.g. DescribeTable) needs to be allowed, why it is blocked, and give exact instructions:
$how_to_extend"
