#!/usr/bin/env python3
"""Generate a nono profile + sandbox kubeconfig for kubectl access to EKS through the nono proxy.

Runs on the HOST. Reads the host kubeconfig (via `kubectl config view --raw`), and for each
requested context creates a nono credential route:
  - upstream      = the real EKS API server URL
  - credential    = cmd:// capture running `aws eks get-token` ON THE HOST (SSO stays on host)
  - tls_ca        = the cluster CA (so the nono proxy can verify the real API server)
  - endpoint_policy = reads allowed, secrets denied; writes + exec/attach/port-forward/proxy
                    go to a human approval dialog (NONO_KUBE_WRITE=approve, default) or are
                    denied (NONO_KUBE_WRITE=deny)
The agent gets a kubeconfig pointing at the real server, with:
  - certificate-authority = nono intercept CA (copied in at launch)
  - tokenFile            = file with the nono phantom token (written at launch)

usage: gen-claude-kube-profile.py <ctx1,ctx2,...> <base-profile> <profile-name> <session-dir>
prints: shell-friendly lines  CAPTURE_PROFILES=<aws profiles>  TOKEN_VARS=<VAR=file ...>
"""
import hashlib, json, os, re, subprocess, sys

ctx_names = [c for c in sys.argv[1].split(",") if c]
base, name, sess = sys.argv[2], sys.argv[3], sys.argv[4]
HOME = os.path.expanduser("~")
KDIR = os.path.join(HOME, ".config/nono/kube")
PROFILES = os.path.join(HOME, ".config/nono/profiles")
os.makedirs(KDIR, mode=0o700, exist_ok=True)
os.makedirs(sess, mode=0o700, exist_ok=True)

kc = json.loads(subprocess.check_output(["kubectl", "config", "view", "--raw", "-o", "json"]))
contexts = {c["name"]: c["context"] for c in kc.get("contexts", [])}
clusters = {c["name"]: c["cluster"] for c in kc.get("clusters", [])}
users = {u["name"]: u["user"] for u in kc.get("users", [])}

def san(s): return re.sub(r"[^A-Za-z0-9]", "_", s).strip("_").lower()

def arg(args, flag):
    return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else None

# deny -> approve -> allow -> default
#   deny:    secrets (values would land in the model context / LLM provider)
#   approve: exec/attach/port-forward/proxy (GET-upgrades, so they must be listed before allow)
#   allow:   all other GET + `kubectl auth can-i`
#   default: approve  -> every write (POST/PUT/PATCH/DELETE) asks a human via the dialog helper
APPROVAL_MODE = os.environ.get("NONO_KUBE_WRITE", "approve")  # approve | deny
if APPROVAL_MODE not in ("approve", "deny"):
    sys.exit("NONO_KUBE_WRITE must be 'approve' or 'deny'")
SECRETS_DENY = [
    {"method": "*", "path": "/api/v1/secrets", "reason": "secrets are not readable by the agent"},
    {"method": "*", "path": "/api/v1/namespaces/*/secrets", "reason": "secrets are not readable by the agent"},
    {"method": "*", "path": "/api/v1/namespaces/*/secrets/**", "reason": "secrets are not readable by the agent"},
]
INTERACTIVE = [
        {"method": "*", "path": "/api/v1/namespaces/*/pods/*/exec", "reason": "kubectl exec"},
        {"method": "*", "path": "/api/v1/namespaces/*/pods/*/attach", "reason": "kubectl attach"},
        {"method": "*", "path": "/api/v1/namespaces/*/pods/*/portforward", "reason": "kubectl port-forward"},
        {"method": "*", "path": "/api/v1/namespaces/*/*/*/proxy", "reason": "API proxy"},
        {"method": "*", "path": "/api/v1/namespaces/*/*/*/proxy/**", "reason": "API proxy"},
        {"method": "*", "path": "/api/v1/nodes/*/proxy", "reason": "node proxy"},
        {"method": "*", "path": "/api/v1/nodes/*/proxy/**", "reason": "node proxy"},
]
POLICY = {
    "default": {"decision": APPROVAL_MODE},
    "deny": SECRETS_DENY + (INTERACTIVE if APPROVAL_MODE == "deny" else []),
    "allow": [
        {"method": "GET", "path": "/**"},
        {"method": "POST", "path": "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"},
        {"method": "POST", "path": "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews"},
    ],
}
if APPROVAL_MODE == "approve":
    POLICY["approve"] = INTERACTIVE

routes, captures, out_clusters, out_users, out_contexts = {}, {}, [], [], []
aws_profiles, token_vars, done_clusters = set(), [], {}

for cn in ctx_names:
    if cn not in contexts:
        sys.exit(f"context '{cn}' not found in kubeconfig")
    ctx = contexts[cn]
    cl_name, us_name = ctx["cluster"], ctx["user"]
    cl, us = clusters[cl_name], users[us_name]
    ex = us.get("exec") or {}
    args = ex.get("args") or []
    if ex.get("command") != "aws" or "get-token" not in args:
        sys.exit(f"context '{cn}': only EKS contexts with `aws eks get-token` are supported")
    prof = next((e["value"] for e in ex.get("env") or [] if e["name"] == "AWS_PROFILE"), None)
    region, cluster_name = arg(args, "--region"), arg(args, "--cluster-name")
    if not (prof and region and cluster_name):
        sys.exit(f"context '{cn}': cannot determine AWS_PROFILE/--region/--cluster-name")
    server = cl["server"].rstrip("/")
    key = (server, prof)
    if key not in done_clusters:
        rid = "kube_" + san(f"{cluster_name}_{hashlib.sha1(server.encode()).hexdigest()[:6]}")
        var = "KUBE_TOKEN_" + rid[5:].upper()
        ca_path = os.path.join(KDIR, f"{rid}-ca.pem")
        import base64
        with open(ca_path, "wb") as f:
            f.write(base64.b64decode(cl["certificate-authority-data"]))
        os.chmod(ca_path, 0o600)
        routes[rid] = {
            "upstream": server,
            "credential_key": f"cmd://{rid}",
            "env_var": var,
            "credential_format": "Bearer {}",
            "tls_ca": ca_path,
            "endpoint_policy": POLICY,
        }
        captures[rid] = {
            "command": [os.path.join(KDIR, "eks-token.sh"), prof, region, cluster_name],
            "timeout_secs": 30,
            "cache_ttl_secs": 600,  # EKS tokens live 15 min
        }
        tok_file = os.path.join(sess, f"{rid}.token")
        done_clusters[key] = (rid, var, tok_file)
        token_vars.append(f"{var}={tok_file}")
        aws_profiles.add(prof)
        out_clusters.append({"name": rid, "cluster": {
            "server": server, "certificate-authority": os.path.join(sess, "proxy-ca.pem")}})
        out_users.append({"name": rid, "user": {"tokenFile": tok_file}})
    rid = done_clusters[key][0]
    c = {"cluster": rid, "user": rid}
    if ctx.get("namespace"):
        c["namespace"] = ctx["namespace"]
    out_contexts.append({"name": cn, "context": c})

route_map = {}
for oc in out_contexts:
    rm = route_map.setdefault(oc["context"]["cluster"], {"contexts": []})
    rm["contexts"].append(oc["name"])
rp = os.path.join(KDIR, "routes.json")
try:
    allr = json.load(open(rp))
except Exception:
    allr = {}
for k, v in route_map.items():
    allr[k] = {"contexts": sorted(set(allr.get(k, {}).get("contexts", []) + v["contexts"]))}
with open(rp, "w") as f:
    json.dump(allr, f, indent=1)

current = kc.get("current-context")
sandbox_kc = {
    "apiVersion": "v1", "kind": "Config",
    "clusters": out_clusters, "users": out_users, "contexts": out_contexts,
    "current-context": current if current in ctx_names else ctx_names[0],
}
with open(os.path.join(sess, "kubeconfig.yaml"), "w") as f:
    json.dump(sandbox_kc, f, indent=1)  # JSON is valid YAML

profile = {
    "meta": {"name": name, "version": "1.0.0",
             "description": f"{base} + kubectl via nono proxy, read-only + writes on {APPROVAL_MODE} ({','.join(ctx_names)})"},
    "extends": base,
    "filesystem": {"read": ["$HOME/.kuberlr"]} if os.path.isdir(os.path.join(HOME, ".kuberlr")) else {},
    # NB: network.approval_backends also switches nono to strict host filtering (every unlisted CONNECT
    # host asks). The dialog helper auto-answers capability_type=network with granted_session, so
    # egress stays open as before; only endpoint_policy "approve" (kube writes/exec) shows a dialog.
    "network": {"credentials": list(routes), "custom_credentials": routes,
                **({"approval_backends": {"dialog": {"type": "webhook",
                      "url": "unix://" + os.path.join(HOME, ".config/nono/approval/approval.sock"),
                      "timeout_secs": 120}},
                    "approval_defaults": {"backend": "dialog"}} if APPROVAL_MODE == "approve" else {})},
    "credential_capture": captures,
    "environment": {"set_vars": {"SBX_NONO_KUBE_CONTEXTS": ",".join(ctx_names), "SBX_NONO_KUBE_WRITE": APPROVAL_MODE}},
}
if not profile["filesystem"]:
    del profile["filesystem"]
with open(os.path.join(PROFILES, f"{name}.json"), "w") as f:
    json.dump(profile, f, indent=2)

print("CAPTURE_PROFILES=" + " ".join(sorted(aws_profiles)))
print("TOKEN_VARS=" + " ".join(token_vars))
