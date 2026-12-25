#!/usr/bin/env bash
# Genera secretos ALEATORIOS de desarrollo como archivos para Docker secrets.
# - Solo desarrollo. Nunca usar estos valores en habilitación/producción.
# - No sobrescribe secretos existentes. Regenerar: `--forzar` (todos) o
#   `--forzar nombre...` (p. ej. `--forzar vault_root_token`). Ojo: Postgres
#   conserva la contraseña con la que se inicializó su volumen.
# - scripts/preparar-produccion.sh lo reutiliza con FE_SECRETOS_HOST (otra carpeta)
#   y FE_SECRETOS_SOLO_SERVIDOR=1 (sin credenciales de desarrollo).
# - Los archivos quedan con permisos 0644 dentro de secrets/ (0700, solo el usuario) porque
#   compose (sin Swarm) monta el archivo tal cual y los contenedores corren con
#   UID distintos al del host. secrets/ está en .gitignore y .dockerignore.
set -euo pipefail

raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${FE_SECRETOS_HOST:-${raiz}/secrets}"
forzar=0
forzar_solo=()
if [[ "${1:-}" == "--forzar" ]]; then
  forzar=1
  shift
  forzar_solo=("$@")
fi

umask 077
mkdir -p "${dir}"
chmod 0700 "${dir}"

aleatorio() {
  # $1 = número de bytes aleatorios; salida hexadecimal (2 caracteres por byte).
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'
  fi
}

escribir() {
  local nombre="$1" valor="$2" archivo="${dir}/$1.txt"
  local regenerar=${forzar}
  if [[ ${forzar} -eq 1 && ${#forzar_solo[@]} -gt 0 ]]; then
    regenerar=0
    local n
    for n in "${forzar_solo[@]}"; do [[ "${n}" == "${nombre}" ]] && regenerar=1; done
  fi
  if [[ -s "${archivo}" && ${regenerar} -eq 0 ]]; then
    echo "existe: secrets/${nombre}.txt (sin cambios)"
    return
  fi
  printf '%s' "${valor}" > "${archivo}"
  chmod 0644 "${archivo}"
  echo "creado: secrets/${nombre}.txt"
}

escribir postgres_password       "$(aleatorio 32)"
escribir minio_root_user         "fe-admin-$(aleatorio 6)"
escribir minio_root_password     "$(aleatorio 32)"
[[ -n "${FE_SECRETOS_SOLO_SERVIDOR:-}" ]] || escribir vault_root_token "dev-$(aleatorio 24)"  # Vault no admite IDs propios con prefijo hvs.
escribir grafana_admin_password  "$(aleatorio 24)"

# Fase 5: roles de Postgres (migrador, api y worker), usuario de MinIO de la app,
# llave de cifrado de PII (32 bytes en hex) y clientes de la API.
escribir postgres_migrador_password "$(aleatorio 32)"
escribir postgres_api_password      "$(aleatorio 32)"
escribir postgres_worker_password   "$(aleatorio 32)"
escribir minio_app_user             "fe-app"
escribir minio_app_password         "$(aleatorio 32)"
escribir fe_pii_clave               "$(aleatorio 32)"

# Fase 7: respaldos (lectura de Postgres y MinIO, y cifrado). Sin
# respaldo_clave los respaldos no se pueden abrir: en producción va también en
# custodia fuera del servidor, junto con fe_pii_clave.
escribir postgres_respaldo_password "$(aleatorio 32)"
escribir postgres_wal_password "$(aleatorio 32)"  # docker-compose.wal.yml
escribir minio_respaldo_user        "fe-respaldo"
escribir minio_respaldo_password    "$(aleatorio 32)"
escribir respaldo_clave             "$(aleatorio 32)"

if [[ -n "${FE_SECRETOS_SOLO_SERVIDOR:-}" ]]; then
  [[ -e "${dir}/fe_api_claves.txt" ]] || printf '# <id> <nit> <sha256 del token>\n' > "${dir}/fe_api_claves.txt"
  chmod 0644 "${dir}/fe_api_claves.txt"
  echo "Secretos aleatorios listos en ${dir} (no se imprimen valores)."
  exit 0
fi

# Token de desarrollo del ERP (NO se monta en ningún contenedor) y archivo de
# clientes de la API con su SHA-256: "<id> <nit> <sha256hex>". NIT ficticio
# de desarrollo; el emisor se registra aparte.
escribir fe_api_token_dev "fe_dev_$(aleatorio 24)"
if [[ ! -s "${dir}/fe_api_claves.txt" || ${forzar} -eq 1 ]]; then
  if command -v sha256sum >/dev/null 2>&1; then
    hash_token="$(tr -d '\n' < "${dir}/fe_api_token_dev.txt" | sha256sum | cut -d' ' -f1)"
  else
    hash_token="$(tr -d '\n' < "${dir}/fe_api_token_dev.txt" | openssl dgst -sha256 -r | cut -d' ' -f1)"
  fi
  escribir fe_api_claves "erp-dev ${FE_NIT_DEV:-900000001} ${hash_token}"
else
  echo "existe: secrets/fe_api_claves.txt (sin cambios)"
fi

echo "Secretos de desarrollo listos en ${dir} (no se imprimen valores)."
