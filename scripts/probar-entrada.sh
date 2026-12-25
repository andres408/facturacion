#!/usr/bin/env bash
# Certificado automático de la entrada (deploy/produccion/entrada) contra Pebble,
# el servidor de pruebas de Let's Encrypt, en una red sin internet. ~20 s.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PEBBLE="ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
n="fe-entrada-prueba"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/${n}.XXXXXX")"
limpiar() {
  docker rm -f "${n}-pebble" "${n}-nginx" >/dev/null 2>&1 || true
  docker network rm "${n}" >/dev/null 2>&1 || true
  case "${tmp}" in */"${n}".??????) rm -rf -- "${tmp}" ;; esac
}
trap limpiar EXIT
falla() { echo "FALLO: $*" >&2; docker logs --tail 15 "${n}-nginx" >&2 || true; docker logs --tail 15 "${n}-pebble" >&2 || true; exit 1; }
chmod 0755 "${tmp}"
printf '%s' '{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000","certificate":"test/certs/localhost/cert.pem","privateKey":"test/certs/localhost/key.pem","httpPort":8080,"tlsPort":8443}}' > "${tmp}/pebble.json"
docker build -q -t facturacion/fe-entrada:dev deploy/produccion/entrada >/dev/null
docker network create --internal "${n}" >/dev/null
docker run -d --name "${n}-pebble" --network "${n}" --network-alias pebble -e PEBBLE_VA_NOSLEEP=1 \
  -v "${tmp}/pebble.json:/p.json:ro" "${PEBBLE}" -config /p.json >/dev/null
docker cp -q "${n}-pebble:/test/certs/pebble.minica.pem" "${tmp}/ca.pem"
chmod 0644 "${tmp}"/*
docker run -d --name "${n}-nginx" --network "${n}" --network-alias prueba.example.com --add-host otro.example.com:127.0.0.1 --read-only --tmpfs /tmp \
  --tmpfs /data:uid=65532,mode=0700 --cap-drop ALL --security-opt no-new-privileges \
  -e FE_DOMINIO=prueba.example.com -e FE_ACME_CORREO=a@example.com -e FE_ACME_URL=https://pebble:14000/dir \
  -e FE_ACME_CA=/ca.pem -v "${tmp}/ca.pem:/ca.pem:ro" facturacion/fe-entrada:dev >/dev/null
pedir() { docker exec "${n}-nginx" wget -q --no-check-certificate -O- "$1" 2>&1 || true; }
for i in $(seq 1 30); do grep -q ' 404 ' <<< "$(pedir https://prueba.example.com:8443/nada)" && break; sleep 1; done
grep -q ' 404 ' <<< "$(pedir https://prueba.example.com:8443/nada)" || falla "no se obtuvo el certificado"
docker logs "${n}-pebble" 2>&1 | grep 'Issued certificate' >/dev/null || falla "el certificado no es de Pebble"
if grep -q ' 404 ' <<< "$(pedir https://otro.example.com:8443/nada)$(pedir https://127.0.0.1:8443/nada)"; then falla "atiende otros nombres"; fi
echo "==> entrada correcta: certificado emitido por ACME y otros nombres rechazados"
