#!/usr/bin/env python3
"""nono approval webhook (protocol v1, unsigned) on a Unix socket -> macOS dialog.

Runs on the HOST, outside any sandbox. nono's proxy POSTs {"backend", "request"} when an
endpoint_policy rule decides "approve"; we show a dialog and answer {"decision": ...}.

Decisions without a dialog:
  - capability_type "network": granted_session. `network.approval_backends` also switches nono
    to strict host filtering (every non-allowlisted CONNECT host asks); we keep egress open.
  - Kubernetes server-side dry-run (write with ?dryRun=All, not exec/attach/port-forward/proxy):
    granted. The API server validates and runs admission but persists nothing.

Dialog buttons: Deny | Allow once | Allow 10 min
"Allow 10 min" is cached HERE (nono treats session answers from credential routes as one-shot),
keyed on (session, route, upstream, method, api path up to namespace/resource, operation),
so e.g. `kubectl apply` of several objects in one namespace doesn't spam dialogs.
Only kube/AWS endpoint requests can be cached; other request types are always asked.

Socket: ~/.config/nono/approval/approval.sock (directory must NOT be writable by the sandbox).
Log:    ~/.config/nono/approval/approvals.log (one JSON line per decision, no credentials).
Fails closed: any error -> denied.
"""
import json, os, re, socketserver, subprocess, sys, threading, time
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler

HOME = os.path.expanduser("~")
DIR = os.path.join(HOME, ".config/nono/approval")
SOCK = os.path.join(DIR, "approval.sock")
LOG = os.path.join(DIR, "approvals.log")
ROUTES = os.path.join(HOME, ".config/nono/kube/routes.json")  # route_id -> {contexts, cluster}
CACHE_TTL = 600
cache, lock, dialog_lock = {}, threading.Lock(), threading.Lock()


def route_info(route_id):
    try:
        return json.load(open(ROUTES)).get(route_id, {})
    except Exception:
        return {}


def scope_key(req):
    """10-min grants only for kube endpoint requests; None => never cache."""
    if req.get("capability_type") != "endpoint" or not req.get("route_id") or not req.get("method"):
        return None
    path = req.get("path") or ""
    # /api/v1/namespaces/<ns>/<resource>/... -> keep up to resource; cluster-scoped -> up to resource
    m = re.match(r"^(/apis?/(?:[^/]+/)?v[^/]+(?:/namespaces/[^/]+)?/[^/]+)", path)
    if not m:
        return None
    return ("endpoint", req.get("session_id"), req.get("route_id"), req.get("upstream"),
            req.get("method"), m.group(1), req.get("operation"))


INTERACTIVE_SUB = re.compile(r"/(exec|attach|portforward|proxy)(/|$)")


def is_k8s_dry_run(req):
    """Write to a kube route with ?dryRun=All (every dryRun value): the API server validates and
    runs admission but persists nothing. Not for exec/attach/port-forward/proxy."""
    if req.get("capability_type") != "endpoint" or not str(req.get("route_id", "")).startswith("kube_"):
        return False
    if req.get("method") not in ("POST", "PUT", "PATCH", "DELETE"):
        return False
    u = urlsplit(req.get("path") or "")
    if INTERACTIVE_SUB.search(u.path):
        return False
    vals = parse_qs(u.query, keep_blank_values=True).get("dryRun", [])
    return bool(vals) and all(v == "All" for v in vals)


def describe(req):
    """Human-readable lines for any capability_type (protocol v1)."""
    t = req.get("capability_type") or "?"
    if t == "endpoint":
        info = route_info(req.get("route_id", ""))
        op = req.get("operation")
        what = f"{req.get('method')} {req.get('path')}" + (f"   [{op}]" if op else "")
        ctxs = ", ".join(info.get("contexts", []))
        extra = [f"Kube contexts: {ctxs}" if ctxs else f"Route: {req.get('route_id')}",
                 f"Host: {req.get('upstream')}", f"Rule: {req.get('rule_label')}"]
        return "API request", what, extra, info.get("contexts", [])
    if t == "capability":
        return "file access", f"{req.get('access')}  {req.get('path')}", [], []
    if t == "network":
        ips = ", ".join(req.get("resolved_ips") or [])
        return "network connection", f"{req.get('protocol') or ''} {req.get('host')}:{req.get('port')}".strip(), \
            ([f"IP: {ips}"] if ips else []), []
    if t == "command":
        args = " ".join(str(a) for a in (req.get("args") or []))
        return "run command", f"{req.get('command')} {args}".strip(), \
            [f"Caller: {req.get('caller')}", f"Rule: {req.get('intercept_rule')}"], []
    if t == "unix_socket":
        return "unix socket", f"{req.get('op')}  {req.get('path')}", [], []
    return f"unknown request type '{t}'", json.dumps(req, ensure_ascii=False)[:400], [], []


def osa_quote(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def ask(req, timeout):
    kind, what, extra, ctxs = describe(req)
    prod = any(re.search(r"(^|[-_/])prod($|[-_/])", c) and "non-prod" not in c and "nonprod" not in c
               for c in ctxs)
    lines = [("⚠️ PRODUCTION\n\n" if prod else "") + f"Claude (nono sandbox) requests: {kind}", "", what, ""]
    lines += [l for l in extra if l]
    if req.get("reason"):
        lines.append(f"Reason: {req.get('reason')}")
    cacheable = scope_key(req) is not None
    text = osa_quote("\n".join(lines))
    give_up = max(5, int(timeout) - 5)
    buttons = '{"Deny","Allow once","Allow 10 min"}' if cacheable else '{"Deny","Allow once"}'
    dlg = (f'display dialog "{text}" buttons {buttons} '
           f'default button "Deny" cancel button "Deny" with title "nono approval" '
           f'with icon caution giving up after {give_up}')
    # System Events is activated so the dialog becomes the frontmost window (iTerm hotkey windows
    # otherwise cover it); afterwards focus goes back to the app that was in front (iTerm).
    # No Automation permission for System Events -> fall back to a plain dialog.
    script = f'''
set prevApp to (path to frontmost application as text)
set res to "Deny"
try
  tell application "System Events"
    activate
    set r to ({dlg})
  end tell
  set res to (button returned of r) & " gave up:" & (gave up of r)
on error errMsg number errNum
  if errNum is not -128 then
    try
      set r to ({dlg})
      set res to (button returned of r) & " gave up:" & (gave up of r)
    end try
  end if
end try
try
  tell application prevApp to activate
end try
return res'''
    try:  # heads-up that survives a floating window: banner + sound
        subprocess.Popen(["afplay", "/System/Library/Sounds/Glass.aiff"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.Popen(["osascript", "-e", f'display notification "{osa_quote(kind)}: {osa_quote(what[:120])}" '
                          'with title "nono: approval needed"'],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    with dialog_lock:  # one dialog at a time
        try:
            out = subprocess.run(["osascript", "-e", script], capture_output=True, text=True,
                                 timeout=give_up + 5).stdout
        except Exception:
            return "denied", "dialog failed"
    if "gave up:true" in out:
        return "timeout", "no answer"
    if "Allow 10 min" in out:
        return "granted_10m", "approved for 10 min"
    if "Allow once" in out:
        return "granted", "approved once"
    return "denied", "denied by user"


class _Auto(Exception):
    pass


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def address_string(self):
        return "unix"

    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            req = body.get("request", {})
            timeout = int(self.headers.get("X-Nono-Timeout-Secs", "60"))
            if req.get("capability_type") == "network":
                # network egress is intentionally open (as without approval backends): no dialog,
                # session-scoped grant so nono doesn't ask again for this host
                raise _Auto("granted_session", "network egress open (auto)")
            if is_k8s_dry_run(req):
                raise _Auto("granted", "kubernetes server-side dry-run (no persistence)")
            key = scope_key(req)
            now = time.time()
            with lock:
                cached = key is not None and cache.get(key, 0) > now
            if cached:
                decision, why = "granted", "cached 10-min approval"
            else:
                decision, why = ask(req, timeout)
                if decision == "granted_10m" and key is not None:
                    with lock:
                        cache[key] = now + CACHE_TTL
                    decision = "granted"
        except _Auto as a:
            decision, why = a.args
        except Exception as e:  # fail closed
            decision, why, req = "denied", f"helper error: {e}", {}
        with open(LOG, "a") as f:
            f.write(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "decision": decision, "why": why,
                                "type": req.get("capability_type"),
                                "what": describe(req)[1] if req else None,
                                "route": req.get("route_id"), "method": req.get("method"),
                                "path": req.get("path"), "operation": req.get("operation"),
                                "session": req.get("session_id")}, ensure_ascii=False) + "\n")
        out = json.dumps({"decision": decision, "reason": why}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class Srv(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    os.chmod(DIR, 0o700)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    srv = Srv(SOCK, H)
    os.chmod(SOCK, 0o600)
    print(f"listening on {SOCK}", file=sys.stderr, flush=True)
    srv.serve_forever()
