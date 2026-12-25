#!/usr/bin/env bash
# Importa a Vault la llave del certificado de firma (.p12), no exportable, y deja
# la cadena pública en secrets/produccion/certificados/firma-cadena.pem.
#
#   docker compose exec vault vault login
#   scripts/importar-p12.sh /ruta/al/certificado.p12
#
# La contraseña se pide por teclado (o llega por FE_P12_CLAVE_FD, un descriptor).
# La llave en claro solo pasa por tuberías y por la memoria del contenedor.
set -euo pipefail
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${FE_SECRETOS_HOST:-${raiz}/secrets/produccion}/certificados"
p12="${1:?uso: $0 <archivo.p12>}"
[[ -r "${p12}" ]] || { echo "no se puede leer ${p12}" >&2; exit 1; }
if [[ -n "${FE_P12_CLAVE_FD:-}" ]]; then IFS= read -r clave <&"${FE_P12_CLAVE_FD}" || [[ -n "${clave}" ]]
else IFS= read -rsp "Contraseña del .p12: " clave; echo; fi
abrir() { openssl pkcs12 -in "${p12}" -passin fd:3 "$@" 3<<< "${clave}" 2>/dev/null; }
viejo=()
abrir -nokeys -out /dev/null || { viejo=(-legacy); abrir -legacy -nokeys -out /dev/null; } \
  || { echo "no se pudo abrir el .p12: contraseña o archivo incorrectos" >&2; exit 1; }
solo_pem() { sed -n '/^-----BEGIN CERT/,/^-----END CERT/p'; }
# Firmante primero y después sus emisores.
cadena="$(abrir "${viejo[@]}" -clcerts -nokeys | solo_pem; abrir "${viejo[@]}" -cacerts -nokeys | solo_pem)"
bits="$(openssl x509 -noout -text <<< "${cadena}" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p')"
[[ "${bits}" =~ ^(2048|3072|4096)$ ]] || { echo "se esperaba una llave RSA de 2048, 3072 o 4096 bits" >&2; exit 1; }
openssl x509 -noout -checkend 0 <<< "${cadena}" >/dev/null || { echo "el certificado está vencido" >&2; exit 1; }
abrir "${viejo[@]}" -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -outform DER | base64 -w0 \
  | docker compose exec -T vault sh -euc '
      umask 077; trap "rm -f /tmp/llave" EXIT; cat > /tmp/llave
      [ -s /tmp/llave ] || { echo "el .p12 no trae llave" >&2; exit 1; }
      if vault read transit/keys/firma-dian >/dev/null 2>&1; then orden=import-version; set --; else orden=import; set -- "type=rsa-$0" exportable=false; fi
      vault transit "${orden}" transit/keys/firma-dian @/tmp/llave "$@" >&2' "${bits}"
version="$(docker compose exec -T vault vault read -field=latest_version transit/keys/firma-dian)"
umask 022
printf '%s\n' "${cadena}" > "${dir}/firma-cadena.pem.nueva"
mv "${dir}/firma-cadena.pem.nueva" "${dir}/firma-cadena.pem"
echo "Llave importada (versión ${version}). Use FE_FIRMA=vault y FE_FIRMA_VERSION=${version} en .env."
echo "Guarde el .p12 fuera de línea y bórrelo de este equipo."
