#!/usr/bin/env python3
"""Forward Boundary (ZTNA) audit events to a SIEM as syslog/UDP in a simple key=value
format (src=.. event=.. path=.. remote=.. from=..) that a custom decoder can parse.

Reads the controller's audit sink through `podman exec <ctr> tail -f` rather than the
host filesystem: the audit file is mode 600 owned by the container's (subuid-mapped)
user, so the host account cannot read it directly, but it owns the rootless container
and can exec into it. No host root, no agent config change.

Only the event type and the operation/endpoint are forwarded. No tokens, no request
bodies, no secret material leaves the box.

Env:
  WAZUH_HOST  (default 127.0.0.1)   SIEM syslog destination
  WAZUH_PORT  (default 514)
  SYSLOG_HOST (default iam-lab)     hostname placed in the syslog line
  CTR         (default iamlab-boundary)   the Boundary container name
"""
import json, os, re, socket, subprocess, time

WAZUH = (os.environ.get("WAZUH_HOST", "127.0.0.1"), int(os.environ.get("WAZUH_PORT", "514")))
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "iam-lab")
CTR = os.environ.get("CTR", "iamlab-boundary")
AUDIT = "/boundary/events/audit.ndjson"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def sani(v, default="-"):
    v = re.sub(r"\s+", "_", str(v)).strip("_")
    return v or default


def send(ev, path, remote):
    ts = time.strftime("%b %e %H:%M:%S")
    msg = (f"<14>{ts} {SYSLOG_HOST} nhilab: src=boundary event={sani(ev)} "
           f"path={sani(path)} remote={sani(remote)} from={sani(remote)}")
    s.sendto(msg.encode(), WAZUH)
    print(msg, flush=True)


def describe(d):
    """Return (event, path, remote, keep) from a Boundary audit record.

    data.request_info.{method,path,client_ip}: method is the HTTP verb (POST/GET) or a
    gRPC /pkg.Service/Method path; the real operation is the suffix of path after ':'
    (authenticate, authorize-session, ...). We forward auth, brokered-session and
    state-changing writes, and drop GET reads and worker<->controller coordination so
    the SIEM sees signal, not heartbeats. Only verb/path/ip are sent; no bodies or tokens."""
    data = d.get("data") or {}
    ri = data.get("request_info") or {}
    method = ri.get("method") or ""
    path = ri.get("path") or ""
    client = ri.get("client_ip") or "127.0.0.1"
    action = path.rsplit(":", 1)[-1].lower() if ":" in path else ""
    grpc = method.rsplit("/", 1)[-1] if method.startswith("/") else ""
    if action == "authorize-session":
        event, keep = "session", True        # brokered target session -> session rule
    elif action == "authenticate":
        event, keep = "auth", True
    elif method.upper() in ("POST", "DELETE", "PATCH", "PUT"):
        event, keep = (action or method.lower()), True
    else:
        event, keep = (grpc or method or "event"), False   # GET reads + gRPC coordination = drop
    wpath = (path or ("/" + grpc) or d.get("id", "-")).replace(" ", "_")
    return event, wpath, client, keep


def tailloop():
    while True:
        try:
            p = subprocess.Popen(
                ["podman", "exec", CTR, "tail", "-n", "0", "-f", AUDIT],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for line in p.stdout:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                ev, path, remote, keep = describe(d)
                if not keep:
                    continue
                send(ev, path, remote)
        except Exception as e:
            print("reconnect:", e, flush=True)
        time.sleep(3)


if __name__ == "__main__":
    tailloop()
