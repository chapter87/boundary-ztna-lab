#!/bin/bash
# Gate helper: auth | session | wazuh — prints a single success token per check so an
# acceptance ledger can assert on it. Used by GATES.md.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
ADDR=http://127.0.0.1:9200
set -a; . "$D/.env"; [ -f "$D/.admin.env" ] && . "$D/.admin.env"; set +a
jget(){ python3 -c "import sys,json;d=json.load(sys.stdin);print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }
token(){ podman exec -e PW="$BADMIN_PASS" iamlab-boundary boundary authenticate password \
         -auth-method-id "$BADMIN_AMID" -login-name "$BADMIN_LOGIN" -password env://PW \
         -addr "$ADDR" -keyring-type=none -format json 2>/dev/null | jget '["item"]["attributes"]["token"]'; }
case "${1:-}" in
  auth)
     T=$(token); [ -n "${T:-}" ] && echo AUTH_OK || echo AUTH_FAIL ;;
  session)
     T=$(token); [ -z "${T:-}" ] && { echo NO_TOKEN; exit 1; }
     TID=$(grep TARGET "$D/.ids" 2>/dev/null | cut -d= -f2)
     SID=$(podman exec -e BT="$T" iamlab-boundary boundary targets authorize-session -id "$TID" \
           -addr "$ADDR" -token env://BT -format json 2>/dev/null | jget '["item"]["session_id"]')
     case "${SID:-}" in s_*) echo SESSION_OK ;; *) echo "SESSION_FAIL sid=${SID:-none}" ;; esac ;;
  wazuh)
     # Confirms the Boundary detection rule actually fired on the Wazuh manager.
     # Set WAZUH_GREP to a command that greps the manager's alerts.json for the rule's
     # description, e.g. (over whatever transport reaches your manager):
     #   export WAZUH_GREP='ssh wazuh-manager "grep -c \"Boundary ZTNA\" /var/ossec/logs/alerts/alerts.json"'
     a=$(eval "${WAZUH_GREP:-echo 0}" 2>/dev/null)
     [ "${a:-0}" -ge 1 ] 2>/dev/null && echo WAZUH_HAS_BOUNDARY || echo "WAZUH_NONE count=${a:-0}" ;;
  *) echo "usage: bchk.sh auth|session|wazuh"; exit 2 ;;
esac
