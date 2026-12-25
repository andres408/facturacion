#!/usr/bin/env bash
# Deja Vault listo para fe-api, fe-worker y los respaldos: motores, políticas
# mínimas, auditoría y credenciales de cada servicio (quedan en
# secrets/produccion). Antes: `docker compose exec vault vault login`.
# Repetirlo rota esas credenciales: anula las anteriores y sus tokens.
set -euo pipefail
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${FE_SECRETOS_HOST:-${raiz}/secrets/produccion}"
umask 077
salida="$(docker compose exec -T vault sh < "${raiz}/deploy/produccion/vault/configurar.sh")"
[[ "$(wc -l <<< "${salida}")" == 6 ]] || { echo "respuesta inesperada de Vault" >&2; exit 1; }
while read -r nombre valor; do
  [[ "${nombre}" =~ ^vault_[a-z]+_(role|secret)_id$ && -n "${valor}" ]] || { echo "respuesta inesperada de Vault" >&2; exit 1; }
  printf '%s' "${valor}" > "${dir}/${nombre}.txt"
  chmod 0644 "${dir}/${nombre}.txt"
done <<< "${salida}"
mapfile -t activos < <(docker compose ps --services --status running | grep -xE 'fe-vault-(api|worker|respaldo)' || true)
[[ ${#activos[@]} -eq 0 ]] || docker compose restart "${activos[@]}"
echo "Vault configurado; credenciales de los servicios en ${dir}"
