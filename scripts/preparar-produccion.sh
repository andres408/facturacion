#!/usr/bin/env bash
# Crea lo que falte para docker-compose.produccion.yml: contraseñas aleatorias,
# CA interna y certificados. No sobrescribe nada. Ver docs/despliegue-vps.md.
#
#   scripts/preparar-produccion.sh
#   scripts/preparar-produccion.sh cliente <id> <nit>   # credencial para un ERP
set -euo pipefail
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export FE_SECRETOS_HOST="${FE_SECRETOS_HOST:-${raiz}/secrets/produccion}"
dir="${FE_SECRETOS_HOST}"

if [[ "${1:-}" == cliente ]]; then
  [[ "${2:-}" =~ ^[a-z0-9-]{3,32}$ && "${3:-}" =~ ^[0-9]{5,15}$ ]] || { echo "uso: $0 cliente <id> <nit sin DV>" >&2; exit 2; }
  [[ -f "${dir}/fe_api_claves.txt" ]] || { echo "corra primero: $0" >&2; exit 1; }
  ! grep -q "^$2 " "${dir}/fe_api_claves.txt" || { echo "ya existe el cliente $2" >&2; exit 1; }
  token="fe_${2}_$(openssl rand -hex 32)"
  # Se agrega en su sitio: el contenedor monta este mismo archivo.
  printf '%s %s %s\n' "$2" "$3" "$(printf '%s' "${token}" | sha256sum | cut -d' ' -f1)" >> "${dir}/fe_api_claves.txt"
  echo "Token de $2 (solo se muestra ahora; entréguelo por un canal seguro):" >&2
  echo "${token}"
  echo "Para activarlo: docker compose restart fe-api" >&2
  exit 0
fi

FE_SECRETOS_SOLO_SERVIDOR=1 "${raiz}/scripts/generar-secretos-dev.sh"
umask 077
# Los llena el usuario (vacío: sin usar).
for n in smtp_usuario smtp_clave respaldo_rclone; do
  [[ -e "${dir}/${n}.txt" ]] || : > "${dir}/${n}.txt"
  chmod 0644 "${dir}/${n}.txt"
done
# Certificados públicos que entrega el usuario: cadena de firma, CA de la DIAN…
mkdir -p "${dir}/certificados"
chmod 0755 "${dir}/certificados"
"${raiz}/scripts/generar-certificados.sh"
