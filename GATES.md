# Acceptance gates — Boundary ZTNA

Every gate below was verified with a command whose output had to contain a decisive
success token (exit 0 **and** an `EXPECT` match), not a hand-written checkbox. **7/7 met.**

Scope: a persistent single-node Boundary (Postgres + combined controller/worker on rootless
Podman) with working admin password auth, at least one brokered TCP target to an existing
host, and a Boundary audit event reaching an on-prem SIEM with a detection rule that fires.

| # | Outcome | Check | Expect |
|---|---------|-------|--------|
| G1 | Postgres container up and healthy | `podman inspect -f '{{.State.Health.Status}}' iamlab-boundary-db` | `healthy` |
| G2 | DB schema initialized (migrations applied) | `psql -tAc "select 'SCHEMA_OK' from boundary_schema_version limit 1"` | `SCHEMA_OK` |
| G3 | Controller healthy on the mapped port | `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18087/health` | `200` |
| G4 | Admin authenticates (token issued) | `./bchk.sh auth` | `AUTH_OK` |
| G5 | A brokered TCP target authorizes a session | `./bchk.sh session` | `SESSION_OK` |
| G6 | Wired into the lab fire-up (start + status + health) | `grep iamlab-boundary fireup.sh && curl .../health` | `FIREUP_INTEGRATED` |
| G7 | A Boundary audit event reaches the SIEM with a rule | `./bchk.sh wazuh` | `WAZUH_HAS_BOUNDARY` |

G5 is the core proof: `authorize-session` returns a session id (`s_...`), i.e. the broker
issued brokered access to the target without the client ever holding a route or credential
to it. G7 is the detection proof: the audit event for that session is classified, shipped,
and raises an alert on the manager.

Built and verified under an acceptance-gate discipline: gates are written before the work,
each check is an inspected command oracle with a negative control, and the ledger is
re-verified before anything is called done — not a trusted self-report.
