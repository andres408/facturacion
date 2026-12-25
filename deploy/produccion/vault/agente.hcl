# Entra a Vault con AppRole y mantiene el token al día en /token (tmpfs
# compartido solo con su servicio, que lo relee en cada uso).
vault {
  address = "https://vault:8200"
  ca_cert = "/run/secrets/ca_interna"
  retry { num_retries = -1 }
}
auto_auth {
  method "approle" {
    config = {
      role_id_file_path                   = "/run/secrets/role_id"
      secret_id_file_path                 = "/run/secrets/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = {
      path = "/token/token"
      mode = 0400
    }
  }
}
