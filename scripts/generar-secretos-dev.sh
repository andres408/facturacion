#!/usr/bin/env bash
# Genera secretos ALEATORIOS de desarrollo como archivos para Docker secrets.
# - Solo desarrollo. Nunca usar estos valores en habilitación/producción.
# - No sobrescribe secretos existentes. Regenerar: `--forzar` (todos) o
#   `--forzar nombre...` (p. ej. `--forzar vault_root_token`). Ojo: Postgres
#   conserva la contraseña con la que se inicializó su volumen.
# - Los archivos quedan con permisos 0644 dentro de secrets/ (0700, solo el usuario) porque
#   compose (sin Swarm) monta el archivo tal cual y los contenedores corren con
#   UID distintos al del host. secrets/ está en .gitignore y .dockerignore.
set -euo pipefail

raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${raiz}/secrets"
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
escribir vault_root_token        "dev-$(aleatorio 24)"  # Vault no admite IDs propios con prefijo hvs.
escribir grafana_admin_password  "$(aleatorio 24)"

echo "Secretos de desarrollo listos en ${dir} (no se imprimen valores)."
