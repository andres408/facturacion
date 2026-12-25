# Vault de producción en una sola máquina: datos cifrados en disco (raft), TLS
# con la CA interna y desbloqueo a mano (3 de 5 llaves) en cada arranque.
storage "raft" {
  path    = "/vault/file"
  node_id = "vault-1"
}
listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/run/secrets/vault_crt"
  tls_key_file    = "/run/secrets/vault_key"
  tls_min_version = "tls13"
  # Solo la red interna llega a este puerto; Prometheus avisa si está sellado.
  telemetry {
    unauthenticated_metrics_access = true
  }
}
telemetry {
  prometheus_retention_time = "1h"
  disable_hostname          = true
}
api_addr     = "https://vault:8200"
cluster_addr = "https://vault:8201"
# Con raft se recomienda desactivar mlock: la máquina no debe usar swap sin cifrar.
disable_mlock = true
ui            = false
