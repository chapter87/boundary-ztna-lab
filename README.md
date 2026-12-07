# boundary-ztna-lab

HashiCorp Boundary wired into a home identity lab as a zero-trust access broker, with every
session audited to a SIEM. A client authenticates to a controller, asks for a *target* by
name, and gets a brokered connection to it — without ever holding a route, an IP, or a
credential for the host behind it. The audit trail of who brokered what is shipped to Wazuh
and alerts.

This is a working single-node build, not a diagram. It runs on rootless Podman, comes up
with one idempotent script, and is checked by seven acceptance gates that each assert on a
command's output rather than a promise.

## Why Boundary

The old model for reaching an internal host is a VPN plus SSH: the VPN drops you onto the
network, and from there you can see everything your firewall rules allow. Boundary inverts
that. There is no network to land on. You prove who you are to the controller, the controller
decides which *targets* your role can reach, and a worker proxies the one connection you were
authorized for. The host never exposes a port to you directly, and when the session ends the
path is gone. For a lab whose whole point is non-human and least-privilege identity, that is
the access layer I wanted in front of the consoles.

## Shape

```
          authenticate + authorize-session              brokered TCP
 client ───────────────────────────────▶ controller ───────────────▶ worker ──▶ target host
 (boundary CLI)                          (API :9200)   (session)    (proxy :9202)   (e.g. a console)
                                              │
                                              │ Postgres (state, sessions, scopes)
                                              │
                                              ▼
                                      audit sink  (cloudevents-json, every request)
                                              │
                                  boundary_forward.py  (tails the sink via `podman exec`)
                                              │  syslog/UDP  src=boundary event=.. path=..
                                              ▼
                                    Wazuh manager  ── rules 100730 / 100731 ── alert
```

One container runs the combined controller + worker; a second runs Postgres. The controller
and worker are the same process here (fine for a lab; split them in production). Everything
listens on loopback or a Podman network except the one published API port.

## What it proves

- **Admin auth** against Boundary's password auth-method issues a real token.
- **A brokered session**: `authorize-session` against a TCP target returns a session id
  (`s_...`). The client is handed a one-time brokered path to the target it never addressed.
- **Detection**: the audit event for that session is classified, shipped, and raises a Wazuh
  alert — so brokered access is visible to the blue team, not just to Boundary's own logs.

## Run it

Prereqs: `podman` (rootless is fine), `python3`, `curl`, `openssl`.

```bash
cp .env.example .env && chmod 600 .env          # set a Postgres password + a demo target host
# generate three DISTINCT base64 keys and paste them into config.hcl:
for p in root worker recovery; do printf '%-8s %s\n' "$p" "$(openssl rand -base64 32)"; done
./up.sh                                          # idempotent: inits the DB once, brings everything up
```

`up.sh` prints `BOUNDARY_UP_DONE` when the controller answers `200` on `/health`, captures
the generated admin login into `.admin.env`, and brokers one demo TCP target to the host you
set in `.env`. Re-running it only starts what is down.

Check the three live outcomes:

```bash
./bchk.sh auth       # -> AUTH_OK
./bchk.sh session    # -> SESSION_OK   (authorize-session returned an s_... id)
./bchk.sh wazuh      # -> WAZUH_HAS_BOUNDARY   (needs WAZUH_GREP set, see bchk.sh)
```

## Detection

`boundary_forward.py` runs as a small user service. It tails the audit sink from *inside*
the container (`podman exec … tail -f`) because the sink file is mode 600 owned by the
container's user — the host account owns the rootless container but can't read the file
directly, and this sidesteps it with no root and no agent-config change. It classifies each
record by the operation in `data.request_info.path` (`:authenticate` → `auth`,
`:authorize-session` → `session`), drops GET reads and worker/controller gRPC chatter, and
ships a one-line `key=value` syslog message. **Only the verb, the endpoint, and the client
IP leave the box — never a token or a request body.**

`wazuh/boundary_rules.xml` turns those lines into alerts: rule **100730** (level 3) matches
any Boundary event, and **100731** (level 6) fires on a brokered session specifically. The
`zz_` filename prefix is load-bearing — Wazuh loads `etc/rules/*.xml` alphabetically and the
decoder's base rule has to be loaded before these can reference it.

## Gotchas I hit (so you don't)

These cost me real time; they're the reason this repo exists in a runnable state.

1. **`env://` is silently wrong for KMS keys.** Boundary resolves `env://VAR` for the
   database URL but *not* for an aead `key` field — it base64-decodes the literal string
   `"env://..."` and dies with `illegal base64 data at input byte 3`. The key bytes have to
   be inlined in `config.hcl`. (That's a secret-in-a-file problem; see Hardening.)

2. **The image runs as a non-root user.** The `hashicorp/boundary` entrypoint drops to the
   `boundary` user, so `config.hcl` must be world-readable (644) and the `events/` directory
   must be 777 — the container writes the audit file as a subuid-mapped uid. Passing
   `--user 0:0` alone does not fix it under rootless Podman.

3. **Combined controller+worker is picky.** In this mode you must *remove* `initial_upstreams`
   from the worker block, and the cluster listener must bind a concrete `127.0.0.1`, never
   `0.0.0.0` — the worker derives its upstream address from that listener and an unspecified
   address is fatal at startup.

## Acceptance gates

Seven gates, all green, in [`GATES.md`](./GATES.md). Each is a command whose output had to
contain a decisive success token; a checked box with no passing run doesn't count.

## Hardening / where this goes next

This is a lab, and it makes lab trade-offs on purpose:

- **KMS keys live inline in `config.hcl`.** Fine for a loopback lab, wrong for anything real.
  The next step is a Vault/OpenBao transit mount or a Podman secret so the key bytes aren't
  at rest in a config file.
- **TLS is disabled on the API and proxy listeners.** They're loopback/published-local only
  here; a real deployment terminates TLS and splits the worker onto its own host.
- **Phase 2 of the lab:** OIDC auth so people log in through the identity provider instead of
  a local password; dynamic credential injection so the broker hands the target a short-lived
  credential at connect time and nothing standing exists; and more brokered targets.

## Layout

```
config.hcl            controller + worker + KMS + audit sink (keys are placeholders here)
up.sh                 idempotent bring-up on rootless Podman
bchk.sh               gate helper: auth | session | wazuh
boundary_forward.py   audit sink -> SIEM syslog forwarder (user service)
wazuh/
  boundary_rules.xml  Wazuh detection rules (100730 / 100731)
GATES.md              the seven acceptance gates
.env.example          secrets/target template (copy to .env, never commit .env)
```

## License

MIT — see [LICENSE](./LICENSE).
