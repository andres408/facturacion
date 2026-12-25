#!/bin/sh
# Completa la plantilla y arranca nginx. Con FE_ENTRADA_CERTIFICADO usa ese
# certificado (ensayo local); si no, pide uno a Let's Encrypt y lo renueva.
set -eu
case "${FE_DOMINIO}" in ''|*[!A-Za-z0-9.-]*) echo "FE_DOMINIO inválido" >&2; exit 1 ;; esac
if [ -n "${FE_ENTRADA_CERTIFICADO:-}" ]; then
  emisor=""
  cert="ssl_certificate ${FE_ENTRADA_CERTIFICADO}; ssl_certificate_key ${FE_ENTRADA_LLAVE};"
else
  case "${FE_ACME_CORREO:-}" in *[!A-Za-z0-9@._+-]*) echo "FE_ACME_CORREO inválido" >&2; exit 1 ;; *@*) ;; *) echo "falta FE_ACME_CORREO" >&2; exit 1 ;; esac
  mkdir -p /data/acme
  emisor="acme_issuer publico { uri ${FE_ACME_URL:-https://acme-v02.api.letsencrypt.org/directory}; contact ${FE_ACME_CORREO}; state_path /data/acme; ssl_trusted_certificate ${FE_ACME_CA:-/etc/ssl/certs/ca-certificates.crt}; ssl_verify on; accept_terms_of_service; }"
  cert='acme_certificate publico; ssl_certificate $acme_certificate; ssl_certificate_key $acme_certificate_key; ssl_certificate_cache max=2;'
fi
sed -e "s|@DOMINIO@|${FE_DOMINIO}|g" -e "s|@EMISOR@|${emisor}|" -e "s|@CERTIFICADO@|${cert}|" \
  /etc/nginx/plantilla.conf > /tmp/nginx.conf
exec nginx -e /dev/stderr -c /tmp/nginx.conf -g 'daemon off;'
