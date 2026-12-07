# HashiCorp Boundary — single-node, combined controller + worker.
#
# Generate three DISTINCT 32-byte base64 keys before the first run:
#   for p in root worker recovery; do printf '%-8s %s\n' "$p" "$(openssl rand -base64 32)"; done
# then paste them into the three `key = "..."` fields below.
#
# Boundary does NOT resolve env:// for the KMS aead `key` field — it base64-decodes the
# literal string "env://..." and dies ("illegal base64 data at input byte 3"). The key
# bytes must be inlined here. env:// IS resolved for the database url, so that stays an env.
# Once real keys are inlined, keep this file out of git (see .gitignore) or move the keys
# to a Vault/OpenBao transit mount or a podman secret — see README "Hardening".

disable_mlock = true

controller {
  name        = "iamlab-controller"
  description = "IAM lab Boundary controller"
  database { url = "env://BOUNDARY_PG_URL" }
}

worker {
  name        = "iamlab-worker"
  description = "IAM lab Boundary worker"
  public_addr = "127.0.0.1:9202"
  # Combined controller+worker: do NOT set initial_upstreams here (it is invalid in this
  # mode), and the cluster listener below must be a concrete IP, never 0.0.0.0 — the worker
  # derives its upstream from it and an unspecified address is fatal.
}

listener "tcp" { purpose = "api"     address = "0.0.0.0:9200" tls_disable = true }
listener "tcp" { purpose = "cluster" address = "127.0.0.1:9201" }
listener "tcp" { purpose = "proxy"   address = "0.0.0.0:9202" tls_disable = true }

kms "aead" { purpose = "root"        aead_type = "aes-gcm" key = "REPLACE_WITH_BASE64_32B_ROOT_KEY"     key_id = "global_root" }
kms "aead" { purpose = "worker-auth" aead_type = "aes-gcm" key = "REPLACE_WITH_BASE64_32B_WORKER_KEY"   key_id = "global_worker" }
kms "aead" { purpose = "recovery"    aead_type = "aes-gcm" key = "REPLACE_WITH_BASE64_32B_RECOVERY_KEY" key_id = "global_recovery" }

# Audit every request to a cloudevents-json sink. boundary_forward.py tails this file and
# ships a one-line summary (verb/path/client-ip only — no tokens, no bodies) to the SIEM.
events {
  audit_enabled = true
  sink {
    name        = "file-audit"
    event_types = ["audit"]
    format      = "cloudevents-json"
    file {
      path      = "/boundary/events"
      file_name = "audit.ndjson"
    }
  }
}
