#!/bin/bash
# Idempotent bring-up for HashiCorp Boundary (single-node controller+worker + Postgres)
# on rootless Podman. Safe to re-run: starts only what is down, inits the DB only once,
# creates the demo brokered target only once.
#
# Prereqs: podman; a .env next to this script (see .env.example); real KMS keys inlined
# into config.hcl. No root required.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
NET=iamlab-boundary-net
IMG=docker.io/hashicorp/boundary:latest
PG=docker.io/library/postgres:16-alpine
set -a; . "$D/.env"; set +a
ADDR=http://127.0.0.1:9200
say(){ printf '  %s\n' "$*"; }
jget(){ python3 -c "import sys,json;d=json.load(sys.stdin);print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }

podman network exists "$NET" 2>/dev/null || { podman network create "$NET" >/dev/null && say "network created"; }

# --- Postgres ---
if ! podman container exists iamlab-boundary-db; then
  podman run -d --name iamlab-boundary-db --network "$NET" \
    -e POSTGRES_USER=boundary -e POSTGRES_PASSWORD="$BOUNDARY_PG_PASS" -e POSTGRES_DB=boundary \
    -v iamlab-boundary-pgdata:/var/lib/postgresql/data \
    --health-cmd 'pg_isready -U boundary -d boundary' --health-interval 5s --health-retries 12 --health-start-period 10s \
    "$PG" >/dev/null && say "db created"
else
  podman start iamlab-boundary-db >/dev/null 2>&1 && say "db started"
fi
for i in $(seq 1 40); do [ "$(podman inspect -f '{{.State.Health.Status}}' iamlab-boundary-db 2>/dev/null)" = healthy ] && break; sleep 2; done
say "db health: $(podman inspect -f '{{.State.Health.Status}}' iamlab-boundary-db 2>/dev/null)"

# --- DB init (once) ---
# NOTE: the hashicorp/boundary image entrypoint drops to the non-root `boundary` user, so
# config.hcl must be world-readable (644) and the events/ dir must be 777 (the container
# writes the audit file as a subuid-mapped uid). --user 0:0 alone is not enough on rootless.
if ! podman exec iamlab-boundary-db psql -U boundary -d boundary -tAc \
     "select 1 from boundary_schema_version limit 1" >/dev/null 2>&1; then
  say "initializing boundary database..."
  podman run --rm --user 0:0 --network "$NET" --env-file "$D/.env" \
    -v "$D/config.hcl:/boundary/config.hcl:ro,z" "$IMG" \
    database init -config /boundary/config.hcl -format json > "$D/.init.json" 2>"$D/.init.err" || { say "INIT FAILED"; tail -5 "$D/.init.err"; exit 2; }
  python3 - "$D/.init.json" "$D/.admin.env" <<'PY'
import sys,json
d=json.load(open(sys.argv[1]))
am=d.get("auth_method") or {}
login=am.get("login_name"); pw=am.get("password"); amid=am.get("auth_method_id")
open(sys.argv[2],"w").write(f"BADMIN_LOGIN={login}\nBADMIN_PASS={pw}\nBADMIN_AMID={amid}\n")
print("  admin captured: login=%s amid=%s"%(login,amid))
PY
  chmod 600 "$D/.admin.env"
else
  say "db already initialized"
fi

# --- Server (controller+worker) ---
if ! podman container exists iamlab-boundary; then
  mkdir -p "$D/events"
  chmod 777 "$D/events" 2>/dev/null || true
  podman run -d --name iamlab-boundary --user 0:0 --network "$NET" --env-file "$D/.env" \
    -p 18087:9200 -p 127.0.0.1:9202:9202 \
    -v "$D/config.hcl:/boundary/config.hcl:ro,z" -v "$D/events:/boundary/events:z" \
    "$IMG" server -config /boundary/config.hcl >/dev/null && say "server created"
else
  podman start iamlab-boundary >/dev/null 2>&1 && say "server started"
fi
for i in $(seq 1 40); do [ "$(curl -s -o /dev/null -w '%{http_code}' -m5 http://127.0.0.1:18087/health 2>/dev/null)" = 200 ] && break; sleep 2; done
say "controller health: $(curl -s -o /dev/null -w '%{http_code}' -m5 http://127.0.0.1:18087/health 2>/dev/null)"

# --- Demo brokered target (once) ---
# Brokers a TCP target to an existing host:port set in .env (TARGET_HOST/TARGET_PORT).
if [ ! -f "$D/.ids" ]; then
  set -a; . "$D/.admin.env"; set +a
  : "${TARGET_HOST:?set TARGET_HOST in .env to an existing host to broker}"
  TOK=$(podman exec -e PW="$BADMIN_PASS" iamlab-boundary boundary authenticate password \
        -auth-method-id "$BADMIN_AMID" -login-name "$BADMIN_LOGIN" -password env://PW \
        -addr "$ADDR" -keyring-type=none -format json 2>/dev/null | jget '["item"]["attributes"]["token"]')
  [ -z "${TOK:-}" ] && { say "auth for resource setup FAILED"; exit 3; }
  bc(){ podman exec -e BT="$TOK" iamlab-boundary boundary "$@" -addr "$ADDR" -token env://BT -format json 2>/dev/null; }
  ORG=$(bc scopes create -scope-id global -name iam-lab -description "IAM lab" | jget '["item"]["id"]')
  PROJ=$(bc scopes create -scope-id "$ORG" -name consoles -description "lab consoles" | jget '["item"]["id"]')
  HC=$(bc host-catalogs create static -scope-id "$PROJ" -name lab-hosts | jget '["item"]["id"]')
  H=$(bc hosts create static -host-catalog-id "$HC" -name demo-host -address "$TARGET_HOST" | jget '["item"]["id"]')
  HS=$(bc host-sets create static -host-catalog-id "$HC" -name demo-set | jget '["item"]["id"]')
  bc host-sets add-hosts -id "$HS" -host "$H" >/dev/null
  T=$(bc targets create tcp -scope-id "$PROJ" -name demo-target -default-port "${TARGET_PORT:-8080}" | jget '["item"]["id"]')
  bc targets add-host-sources -id "$T" -host-source "$HS" >/dev/null 2>&1 || bc targets add-host-sets -id "$T" -host-set "$HS" >/dev/null 2>&1
  printf 'ORG=%s\nPROJ=%s\nTARGET=%s\n' "$ORG" "$PROJ" "$T" > "$D/.ids"; chmod 600 "$D/.ids"
  say "demo target created: $T (demo-target -> \$TARGET_HOST:${TARGET_PORT:-8080})"
else
  say "demo target already present: $(grep TARGET "$D/.ids" | cut -d= -f2)"
fi
echo "BOUNDARY_UP_DONE"
