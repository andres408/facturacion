#!/usr/bin/env bash
# CA interna y certificados TLS de Postgres, MinIO y Vault para producción.
#
#   scripts/generar-certificados.sh            # crea lo que falte
#   scripts/generar-certificados.sh --renovar  # certificados nuevos, misma CA
#
# Quedan en secrets/produccion/tls (o FE_SECRETOS_HOST/tls). Ningún contenedor
# recibe `ca.key`: conviene guardarla fuera del servidor y traerla para renovar.
set -euo pipefail
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
base="${FE_SECRETOS_HOST:-${raiz}/secrets/produccion}"
dir="${base}/tls"
umask 077
mkdir -p "${dir}"
chmod 0700 "${base}"
chmod 0755 "${dir}"  # protegido por la carpeta de arriba
cd "${dir}"
llave() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

if [[ ! -s ca.crt ]]; then
  llave ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=CA interna de facturacion" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
  chmod 0644 ca.crt
  echo "creada: CA interna (10 años)"
fi
# Los `-prueba` solo se usan en el ensayo local.
for s in postgres minio vault smtp-prueba entrada-prueba; do
  [[ -s "${s}.crt" && "${1:-}" != --renovar ]] && continue
  [[ -s ca.key ]] || { echo "falta ${dir}/ca.key: tráigala de donde la guardó" >&2; exit 1; }
  nombre="${s/smtp-prueba/mailpit}"; nombre="${nombre/entrada-prueba/fe-entrada}"
  llave "${s}.key.nueva"
  openssl req -new -key "${s}.key.nueva" -subj "/CN=${nombre}" \
    | openssl x509 -req -CA ca.crt -CAkey ca.key -sha256 -days 730 -out "${s}.crt.nuevo" -extfile <(
        printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
          "extendedKeyUsage=serverAuth" "subjectAltName=DNS:${nombre},DNS:localhost,IP:127.0.0.1" \
          "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid") 2>/dev/null
  openssl verify -CAfile ca.crt "${s}.crt.nuevo" >/dev/null
  # Los contenedores corren con otros UID; protege la carpeta 0700.
  chmod 0644 "${s}.key.nueva" "${s}.crt.nuevo"
  mv "${s}.key.nueva" "${s}.key"
  mv "${s}.crt.nuevo" "${s}.crt"
  echo "creado: ${s} (2 años)"
done
# La fecha más próxima, para el aviso FeCertificadosPorVencer.
for c in *.crt; do date -d "$(openssl x509 -in "${c}" -noout -enddate | cut -d= -f2)" +%s; done | sort -n | sed -n 1p > vence.txt
chmod 0644 vence.txt
echo "Listo. El primero vence el $(date -d "@$(cat vence.txt)" +%F)."
