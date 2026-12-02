# nono-claude-sandbox

Run [Claude Code](https://claude.com/claude-code) inside a [nono](https://github.com/nolabs-ai/nono) kernel sandbox on macOS. The agent gets read-only AWS access and `kubectl` access, but never sees your AWS keys, your SSO session, your SSH keys or your kubeconfig. Writes to the cluster need a click in a macOS dialog.

```
cs        # Claude in the sandbox: current project only
cs-aws    # + read-only AWS (agent sees placeholder keys only)
cs-ops    # + kubectl: reads are free, writes need your approval
```

> Tested with nono 0.82.0, pack `nolabs-ai/claude` 0.1.5, macOS (Seatbelt), EKS. Linux needs changes (see [Limitations](#limitations)).

## Why

A coding agent with shell access runs as **you**. If a prompt injection in a README, an issue or a web page tells it to `cat ~/.aws/sso/cache/*.json` and `curl` the result somewhere, that works. So does `rm -rf ~/something` by mistake, or leaking `GITHUB_TOKEN` from its own environment.

This setup addresses:

| Threat | How |
|---|---|
| Agent reads `~/.aws`, `~/.ssh`, `~/.kube`, shell history, `gh` config | Seatbelt profile denies these paths at the kernel level |
| Agent writes or deletes outside the project | only the current directory is writable |
| Tokens leak via the agent's own env (`AWS_*`, `*_TOKEN`, `*API_KEY*`) | `environment.deny_vars` strips them before launch |
| Agent needs AWS but must not hold keys | nono's SigV4 proxy re-signs requests **on the host**; the sandbox only has a placeholder key |
| Agent needs `kubectl` but must not hold an EKS token | the proxy injects a fresh EKS token **on the host**; the sandbox only has a phantom token |
| Agent changes something in the cluster | every non-GET request goes to a macOS approval dialog (or is denied outright) |

What it does **not** protect against is listed in [Limitations](#limitations). Read that section.

## How it works

```
 host                                         sandbox (Seatbelt)                     AWS / EKS
 ────                                         ─────────────────                      ─────────
 ~/.aws (SSO cache)   ✗ not readable          claude
 ~/.kube, ~/.ssh      ✗ not readable            │
                                                │ aws ec2 describe-instances
                                                │   AWS_ACCESS_KEY_ID=NONOPLACEHOLDER0001
                                                │ kubectl get pods
                                                │   Bearer <phantom token>
                                                ▼
 nono proxy  ◄──────────── HTTPS_PROXY ─────────┘
   1. phantom/placeholder valid?
   2. endpoint_policy: deny → approve → allow → default
        approve ──► nono-approval-dialog.py (unix socket) ──► macOS dialog
   3. AWS: re-sign with SigV4 using the SSO profile (host)
      EKS:  run `aws eks get-token` (host), inject Bearer
   └──────────────────────────────────────────────────────────────────────────────►  real API
```

### Pieces

| File | Installed to | Role |
|---|---|---|
| `profiles/claude-safe.json` | `~/.config/nono/profiles/` | base profile: extends `nolabs-ai/claude`, denies `.env`, `*.pem`, `*.key`, strips `AWS_*`, `*_TOKEN`, `*_SECRET*`, `*API_KEY*` |
| `generators/gen-claude-aws-profile.py` | `~/.config/nono/` | generates `claude-aws-<profile>.json`: SigV4 routes per AWS service, read-only operations, always-deny list (`GetSecretValue`, `AssumeRole*`, `Decrypt`, `Invoke*`, ...) |
| `generators/gen-claude-kube-profile.py` | `~/.config/nono/` | reads your kubeconfig and generates a route per EKS cluster + a sandbox kubeconfig with no secrets |
| `kube/eks-token.sh` | `~/.config/nono/kube/` | runs on the host: `aws eks get-token` |
| `approval/nono-approval-dialog.py` | `~/.config/nono/approval/` | nono [approval webhook](https://github.com/nolabs-ai/nono/blob/main/docs/protocols/approval-webhook-v1.md) on a unix socket → macOS dialog |
| `hooks/nono-context.sh` | `~/.claude/hooks/` | Claude Code hook: tells the agent it is sandboxed, what is allowed and why a call failed |
| `shell/nono-claude.zsh` | `~/.config/nono/` | `cs`, `cs-aws`, `cs-aws-env`, `cs-ops` |
| `profiles/claude-aws-env.json` | `~/.config/nono/profiles/` | alternative: short-lived role keys in env (agent sees temp keys, not the SSO session) |
| `tools/probe.sh` | — | verifies what is actually blocked |

## Quick start

Prerequisites: macOS, [Homebrew](https://brew.sh), AWS CLI v2 with SSO profiles, `jq`, `python3`, Claude Code; `kubectl` + EKS for `cs-ops`.

```bash
brew install nono
nono pull nolabs-ai/claude

git clone https://github.com/ruslan-rm/nono-claude-sandbox && cd nono-claude-sandbox
./install.sh                     # never overwrites existing files without --force
echo 'source ~/.config/nono/nono-claude.zsh' >> ~/.zshrc && source ~/.zshrc
```

Then merge `claude/settings.hooks.json` into `~/.claude/settings.json` (`install.sh` prints a `jq` one-liner).

The examples assume AWS SSO profiles named `dev`, `stage`, `prod` and kube contexts with the same names. Defaults are `dev` / `dev`; change them per launch or globally:

```bash
export NONO_CLAUDE_DEFAULT_AWS_PROFILE=dev       # before sourcing nono-claude.zsh
export NONO_CLAUDE_DEFAULT_KUBE_CONTEXTS=dev
```

## Usage

```bash
cs                                        # no AWS, no kube
cs --continue                             # any args go to claude
cs-aws                                    # read-only AWS as SSO profile "dev"
NONO_AWS_PROFILE=stage cs-aws             # another account (profile is generated on first use)
cs-ops                                    # AWS read-only + kubectl, writes via dialog
NONO_KUBE_CONTEXTS=dev,stage cs-ops       # several clusters (even in different accounts)
NONO_AWS_PROFILE=none cs-ops              # kube only
NONO_KUBE_WRITE=deny cs-ops               # strict read-only kube, no dialogs
NONO_AWS_PROFILE=prod NONO_KUBE_CONTEXTS=prod NONO_KUBE_WRITE=deny cs-ops   # prod: explicit, read-only
```

If the SSO session is expired, the wrappers run `aws sso login` for you, on the host.

### Extending access mid-work

Permissions are fixed at launch, on purpose: nothing inside the sandbox can widen them. To add an account or a cluster, exit Claude (`/exit`) and relaunch with `--continue`. The conversation continues, with the new permissions:

```bash
NONO_KUBE_CONTEXTS=dev,stage cs-ops --continue
NONO_AWS_PROFILE=stage NONO_KUBE_CONTEXTS=stage,dev cs-ops --continue
```

| What | Per session | Why |
|---|---|---|
| kube contexts | any number, any accounts | one proxy route per cluster, each with its own SSO profile for the token |
| AWS account for `aws ...` | one (`NONO_AWS_PROFILE`) | proxy routes match AWS hostnames (`ec2.*.amazonaws.com`), so two accounts can't be told apart |
| new AWS service / operation | after editing the generator | `routes` / `READ_OPS` in `gen-claude-aws-profile.py`, then `rm ~/.config/nono/profiles/claude-aws-<profile>.json` |
| kube policy | after editing the generator | `POLICY` in `gen-claude-kube-profile.py` (regenerated on every launch) |

## AWS: what the agent can do

Read-only operations (`Describe*`, `List*`, `Get*`, `FilterLogEvents`, `Lookup*`, `Search*`) on: `sts` (`GetCallerIdentity` only), `ec2`, `ecs`, `logs`, `cloudformation`, `rds`, `monitoring`, `elasticloadbalancing`; `lambda` (list functions only, because `GetFunction` returns env vars); `s3` (`GET`/`HEAD`).

Always denied, even if they match `Get*`: `AssumeRole*`, `GetSessionToken`, `GetFederationToken`, `GetAuthorizationToken`, `GetPasswordData`, `GetSecretValue`, `GetParameter*`, `Decrypt`, `GenerateDataKey*`, `GetRoleCredentials`, `GetFunction*`, `Invoke*`, `GetLaunchTemplateData`, and requests whose operation nono can't determine (`Unknown`).

A service without a route fails with `invalid security token`: the request goes to AWS with the placeholder key.

## Kubernetes: what the agent can do

| Action | `NONO_KUBE_WRITE=approve` (default) | `NONO_KUBE_WRITE=deny` |
|---|---|---|
| `get`, `describe`, `logs`, `top`, `events`, `auth can-i` | allowed | allowed |
| `secrets` (any verb) | **denied** | **denied** |
| `apply`, `create`, `patch`, `delete`, `scale`, `rollout restart` | **dialog** | denied |
| same with `--dry-run=server` | allowed (nothing is persisted) | denied |
| `exec`, `attach`, `port-forward`, `cp` | **not possible**: nono doesn't pass the WebSocket/SPDY upgrade (see below) | denied |
| API `proxy` subresource | **dialog** | denied |
| `helm list` (reads release secrets) | doesn't work | doesn't work |

How the kubeconfig trick works: `client-go` refuses to send bearer tokens over plain `http://`, so the sandbox kubeconfig points at the **real** `https://` API server. `HTTPS_PROXY` sends traffic to nono, which intercepts TLS; the kubeconfig trusts nono's intercept CA (copied in at launch) and reads a phantom token from a `tokenFile`. nono swaps the phantom for a real EKS token generated on the host (`cmd://` credential capture, cached 10 minutes).

### Approval dialog

```
┌ nono approval ─────────────────────────────────────────────┐
│ ⚠️ PRODUCTION                       (prod contexts only)    │
│ Claude (nono sandbox) requests: API request                │
│                                                            │
│ DELETE /api/v1/namespaces/default/pods/api-7f9c            │
│                                                            │
│ Kube contexts: dev                                         │
│ Host: https://XXXX.gr7.us-east-1.eks.amazonaws.com         │
│ Rule: endpoint_policy.default[DELETE /api/v1/...]          │
│            [ Deny ]  [ Allow once ]  [ Allow 10 min ]      │
└────────────────────────────────────────────────────────────┘
```

- **Deny** or no answer: `Error from server (Forbidden): unknown (...)`. That is nono, not RBAC; the hook tells the agent so, and tells it not to retry.
- **Allow 10 min** is scoped to session + cluster + method + namespace/resource, so a `kubectl apply` of several Deployments asks once.
- A sound plus a notification banner announce each dialog, and the dialog activates itself so it isn't hidden behind a floating terminal. If you use an iTerm2 hotkey window, untick *Floating window* in its settings, or it will still cover the dialog.
- Decisions are logged to `~/.config/nono/approval/approvals.log` (no tokens).
- Why not a `kubectl` wrapper such as [kubectl-readonly](https://github.com/Evaneos/kubectl-readonly)? Its authors call it an "anti-footgun tool, not a security boundary": the agent can just call the real `kubectl`, or `curl`. Here the decision is made by a proxy outside the sandbox, so it applies to whatever client the agent uses.

Gotcha: `network.approval_backends` in nono also switches on strict host filtering, so every outbound host would ask (including `api.anthropic.com`). The helper answers `network` requests with `granted_session` automatically, which keeps egress as open as it is without approvals. If you want egress filtering, change that branch to show a dialog or add an `allow_domain` list.

## How the agent learns about the sandbox

| Layer | What it does |
|---|---|
| `nono@nolabs-ai` plugin (from the pack) | on `Operation not permitted` for a file, runs `nono why` and suggests `--read`/`--allow` |
| `SessionStart` hook | tells Claude which profile it runs in, which AWS services/operations are allowed (read from the profile), which kube contexts, and how writes work |
| `PostToolUse` / `PostToolUseFailure` (Bash) hook | recognises nono refusals for `aws` / `kubectl` (403 from the proxy, no route, expired SSO, denied dialog vs real RBAC) and tells Claude to explain the exact block and how *you* extend it, instead of hunting for credentials |

## Verify

```bash
nono why --profile claude-safe --workdir "$PWD" --path ~/.aws/sso/cache --op read
# DENIED  Reason: filesystem_deny

mkdir -p /tmp/nono-test/proj && cd /tmp/nono-test/proj && echo SECRET=1 > .env && echo hi > ok.txt
nono run -s --profile claude-safe --allow-cwd -- /bin/bash /path/to/tools/probe.sh
```

Expected: `blocked` for `~/.aws`, `~/.ssh`, `~/.kube`, `~/Documents`, history, `~/.config/gh`, `.env`, writes to `~/`; `OPEN` for project read/write and `~/.claude`; `0` AWS/token env vars.

Inside `cs-ops`, try:

```bash
aws sts get-caller-identity            # works, signed on the host
aws secretsmanager list-secrets        # invalid token: no route
aws ec2 create-tags ...                # 403 from the proxy
kubectl get pods -A                    # works
kubectl get secrets                    # Forbidden (nono)
kubectl delete pod x --dry-run=server  # works, no dialog
kubectl delete pod x                   # dialog
```

## Limitations

- **Other processes' environment is readable.** On macOS a sandboxed process can read the env of any process of the same user via `sysctl(KERN_PROCARGS2)` (your shells, IDE, the parent `claude`). Seatbelt `sysctl-read` rules don't stop it (tested). Don't `export` secrets in `~/.zshrc`; inject them per command, e.g. `GITLAB_TOKEN=$(security find-generic-password -s gitlab -w) glab ...`. Tracked in [nolabs-ai/nono#1821](https://github.com/nolabs-ai/nono/issues/1821). For real isolation use a separate macOS user or a VM.
- **Network egress is open.** The agent can still send project contents anywhere. Restrict with `network.allow_domain` if that matters to you.
- **The keychain is open** (the pack needs it for Claude's own OAuth token). Other items are protected by keychain ACLs, so don't click "Always Allow" during an agent session.
- **The SSO role's permissions are the real ceiling.** The proxy policy is a filter on top. If the role is `AdministratorAccess`, a bug in the policy (or your click on "Allow") runs with admin rights. Use a read-only permission set for agent work where you can.
- **Secrets in the project** other than `.env`, `*.pem`, `*.key` (e.g. `terraform.tfvars`) are visible; add them to `filesystem.deny`.
- **No `kubectl exec` / `attach` / `port-forward` / `cp` from the sandbox** (verified with kubectl 1.35, nono 0.82). kubectl first tries a WebSocket upgrade, which nono rejects on `custom_credentials` routes (`no matching WebSocket upgrade rule`; WebSocket `upgrades` exist only for `credential_providers` routes), then falls back to SPDY (`POST` + `Upgrade`), which nono rejects outright (`upgrade requires GET over HTTP/1.1`). It fails closed, before the policy and without a dialog. Run these yourself in a normal terminal; the hook tells the agent to hand you the command. Feature request: [nolabs-ai/nono#2396](https://github.com/nolabs-ai/nono/issues/2396).
- **S3 presigned URLs** don't work (the proxy signs only requests with an `Authorization` header).
- **One AWS account per session** for `aws ...` commands (see above).
- **Linux**: Landlock can't deny inside an allowed directory, so the `deny` lists behave differently; the wrappers also use macOS-only bits (`osascript`, `afplay`).

## References

- nono: <https://github.com/nolabs-ai/nono>, `nono profile guide`, `nono profile schema`
- nono credential injection / AWS SigV4: <https://nono.sh/docs/cli/features/credential-injection.md>
- nono networking: <https://nono.sh/docs/cli/features/networking.md>
- nono approval webhook protocol: <https://github.com/nolabs-ai/nono/blob/main/docs/protocols/approval-webhook-v1.md>
- Kudelski Security, *Sandboxing AI Coding Agents*: <https://kudelskisecurity.com/research/sandboxing-coding-agents>
- cloudonaut, *Secure AWS credentials for Claude Code*: <https://cloudonaut.io/secure-aws-credentials-for-claude-code-and-coding-agents/>
- OpenShell, AWS SigV4 credential signing: <https://docs.nvidia.com/openshell/how-it-works/providers/aws>

## License

MIT
