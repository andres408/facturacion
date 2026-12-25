#!/usr/bin/env bash
# Ensaya docker-compose.produccion.yml de punta a punta con datos ficticios, en
# un proyecto aislado (`fe-prod-prueba`, volúmenes en memoria, 127.0.0.1:18443).
#
#   scripts/probar-produccion.sh              # construye las imágenes
#   scripts/probar-produccion.sh --sin-build  # usa las facturacion/*:dev
#
# Sigue los pasos de docs/despliegue-vps.md: prepara secretos y certificados,
# inicia Vault, importa un .p12 de prueba y emite por HTTPS una factura firmada en
# Vault. Después reinicia Vault (sellado), recupera Vault de su copia y revisa
# el TLS y el aislamiento. No usa internet, la DIAN ni secrets/.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
titulo() { echo "==> $*"; }
falla() { echo "FALLO: $*" >&2; exit 1; }
tmp="$(mktemp -d "${TMPDIR:-/tmp}/fe-prod-prueba.XXXXXX")"
export COMPOSE_PROJECT_NAME=fe-prod-prueba COMPOSE_ENV_FILES=/dev/null
export COMPOSE_FILE=docker-compose.yml:docker-compose.wal.yml:docker-compose.produccion.yml:docker-compose.produccion-local.yml:deploy/produccion/docker-compose.prueba.yml
export FE_SECRETOS_HOST="${tmp}/secretos" FE_DOMINIO=localhost FE_PUERTO_HTTP=18081 FE_PUERTO_HTTPS=18443
export FE_SALIDA_SMTP_HOST=mailpit FE_SMTP_REMITENTE="Prueba <a@example.com>" FE_CORREO_DOMINIO=example.com
export FE_AVISOS_DE=avisos@example.com FE_AVISOS_PARA=operaciones@example.com
export FE_FIRMA=vault FE_SECRETOS=vault FE_PG_MEMORIA=512M GRAFANA_HOST_PORT=13000
limpiar() {
  local rc=$?
  if [[ ${rc} -ne 0 ]]; then
    docker compose ps -a >&2 || true
    docker compose logs --no-color --tail 15 fe-api fe-worker vault fe-vault-api postgres minio minio-init fe-migrar fe-entrada fe-respaldo alertmanager >&2 || true
  fi
  docker compose down --remove-orphans >/dev/null 2>&1 || true
  case "${tmp}" in */fe-prod-prueba.??????) rm -rf -- "${tmp}" ;; esac
}
trap limpiar EXIT

[[ "${1:-}" == --sin-build ]] || { titulo "imágenes"; docker compose build -q; }
titulo "secretos, certificados y Vault"
scripts/preparar-produccion.sh >/dev/null
docker compose up -d --wait guardian vault >/dev/null 2>&1 || falla "vault no arranca"
v() { docker compose exec -T vault vault "$@"; }
iniciar() { v operator init -key-shares=5 -key-threshold=3 -format=json > "$1"; }
desbloquear() { # las llaves van por la entrada estándar
  local i
  for i in 0 1 2; do
    python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][int(sys.argv[2])], end="")' "$1" "${i}" \
      | v write -field=sealed sys/unseal key=- >/dev/null
  done
  for i in $(seq 1 20); do v status >/dev/null 2>&1 && return; sleep 1; done
  falla "vault sigue sellado"
}
entrar() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"], end="")' "$1" | v login - >/dev/null; }
iniciar "${tmp}/llaves.json"; desbloquear "${tmp}/llaves.json"; entrar "${tmp}/llaves.json"
scripts/configurar-vault.sh >/dev/null
scripts/configurar-vault.sh >/dev/null  # se puede repetir

titulo "certificado de firma (.p12 ficticio) a Vault"
(
  cd "${tmp}"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout raiz.key -out raiz.pem -days 30 -subj "/CN=ECD ficticia" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout firma.key -subj "/CN=EMPRESA FICTICIA SAS/serialNumber=900000001" 2>/dev/null \
    | openssl x509 -req -CA raiz.pem -CAkey raiz.key -days 20 -out firma.pem \
        -extfile <(printf 'keyUsage=critical,digitalSignature,nonRepudiation\nbasicConstraints=CA:FALSE\n') 2>/dev/null
  openssl pkcs12 -export -inkey firma.key -in firma.pem -certfile raiz.pem -out firma.p12 -passout pass:ficticia
)
FE_P12_CLAVE_FD=4 scripts/importar-p12.sh "${tmp}/firma.p12" 4<<< ficticia >/dev/null
printf '%s' 00000000-0000-4000-8000-000000000001 | v kv put -mount=secret fe/software-carga software_id=- >/dev/null
printf '%s' 12345 | v kv patch -mount=secret fe/software-carga pin=- >/dev/null
printf '%s' clave-tecnica-ficticia-0123456789 | v kv put -mount=secret fe/rango-carga clave_tecnica=- >/dev/null
token="$(scripts/preparar-produccion.sh cliente erp-prueba 900000001 2>/dev/null)"

titulo "stack completo"
docker compose up -d --wait >"${tmp}/up" 2>&1 || { cat "${tmp}/up" >&2; falla "el stack no arranca"; }
admin() { docker compose run --rm -T fe-admin "$@" 2>"${tmp}/admin" || falla "fe-admin $*: $(cat "${tmp}/admin")"; }
admin emisor crear --datos - --ambiente pruebas --secretos-ref software-carga >/dev/null <<'J'
{"tipo_organizacion": "1", "identificacion": {"tipo": "31", "numero": "900000001", "dv": 2}, "razon_social": "Emisor Ficticio S.A.S.",
 "regimen": "01", "responsabilidades": ["O-13"], "direccion": {"pais": "CO", "departamento": "11", "municipio": "11001", "linea": "Cra. 7 # 12-34"}}
J
admin rango crear 900000001 --clase factura --prefijo SETP --resolucion 18760000001 --desde 990000000 --hasta 995000000 \
  --vigencia-desde 2019-01-19 --vigencia-hasta 2090-01-19 --clave-tecnica-ref rango-carga >/dev/null
admin rango listar 900000001 | grep -q $'\tSETP\t.*\tvigente$' || falla "el rango no quedó vigente"
python3 -I - "${tmp}/factura.json" <<'PY'
import json, sys
linea = {"descripcion": "Servicio de prueba", "cantidad": "1", "unidad": "94", "precio_unitario": "100000.00",
         "descuentos_cargos": [], "impuestos": [{"tributo": "01", "tarifa": {"porcentaje": "19"}}]}
json.dump({"tipo": "01", "operacion": "10", "prefijo": "SETP",
  "adquirente": {"tipo_organizacion": "2", "identificacion": {"tipo": "13", "numero": "1098765432"},
    "razon_social": "Adquirente Ficticio", "regimen": "ZZ", "responsabilidades": ["R-99-PN"], "correo": "adquirente@example.com"},
  "medios_pago": [{"forma": "1", "medio": "10"}], "notas": ["Prueba"],
  "documento": {"lineas": [linea], "descuentos_cargos": [], "anticipos": [], "retenciones": [], "redondeo": "0"}}, open(sys.argv[1], "w"))
PY
printf 'header = "Authorization: Bearer %s"\n' "${token}" > "${tmp}/curl"
api() { curl -sS -K "${tmp}/curl" --cacert "${FE_SECRETOS_HOST}/tls/ca.crt" -m 20 "$@"; }
emitir() { # $1 llave; deja la respuesta en ${tmp}/r y escribe el estado
  api -o "${tmp}/r" -w '%{http_code}' -H 'Content-Type: application/json' -H "Idempotency-Key: $1" \
    --data-binary @"${tmp}/factura.json" https://localhost:18443/v1/facturas
}
sql() { docker compose exec -T postgres psql -X -q -U facturacion -d facturacion -Atc "$1"; }

titulo "factura por HTTPS, firmada en Vault"
e="$(emitir una)"; [[ "${e}" == 201 ]] || falla "emitir: ${e} $(cat "${tmp}/r")"
id="$(sql 'SELECT id FROM fe.documentos LIMIT 1')"
api -f -o "${tmp}/factura.xml" "https://localhost:18443/v1/documentos/${id}/xml" || falla "no se pudo descargar el XML"
python3 -I - "${tmp}" <<'PY' || falla "el XML no lleva el certificado importado"
import re, sys
d = sys.argv[1]
limpio = lambda s: re.sub(r"\s", "", s)
cert = limpio(re.search(r"BEGIN CERTIFICATE-----(.*?)-----END", open(d + "/firma.pem").read(), re.S)[1])
xml = open(d + "/factura.xml").read()
sys.exit(0 if cert in map(limpio, re.findall(r"X509Certificate>([^<]+)<", xml)) else 1)
PY
XML_IMAGE="$(sed -n 's/^XML_IMAGE="${XML_IMAGE:-\(.*\)}"$/\1/p' scripts/ci-local.sh)"
if docker image inspect "${XML_IMAGE}" >/dev/null 2>&1; then
  docker run --rm --network none --user "$(id -u):$(id -g)" -v "${tmp}:/d:ro" --entrypoint xmlsec1 "${XML_IMAGE}" --verify --enabled-reference-uris empty,same-doc \
    --id-attr:Id http://uri.etsi.org/01903/v1.3.2#:SignedProperties --id-attr:Id http://www.w3.org/2000/09/xmldsig#:KeyInfo \
    --trusted-pem /d/raiz.pem /d/factura.xml >"${tmp}/xmlsec" 2>&1 || falla "firma inválida: $(cat "${tmp}/xmlsec")"
else echo "(sin ${XML_IMAGE}: la firma no se verificó con xmlsec1)"; fi

titulo "rotar las credenciales de Vault"
cp "${FE_SECRETOS_HOST}"/vault_api_{role,secret}_id.txt "${tmp}/"
entrar_api() { # $1: carpeta con las credenciales; sin imprimir el token
  docker compose exec -T vault sh -c 'cat > /tmp/s; vault write -field=token auth/approle/login role_id="$(sed -n 1p /tmp/s)" secret_id="$(sed -n 2p /tmp/s)" >/dev/null 2>&1; r=$?; rm -f /tmp/s; exit $r' \
    < <(cat "$1/vault_api_role_id.txt"; echo; cat "$1/vault_api_secret_id.txt"; echo)
}
entrar_api "${tmp}" || falla "la credencial vigente no entra"
scripts/configurar-vault.sh >/dev/null 2>&1 || falla "no se pudo rotar"
if entrar_api "${tmp}"; then falla "la credencial anterior sigue sirviendo"; fi
for i in $(seq 1 20); do e="$(emitir rotada)"; [[ "${e}" == 201 ]] && break; sleep 1; done
[[ "${e}" == 201 ]] || falla "tras rotar: ${e} $(cat "${tmp}/r")"

titulo "TLS y aislamiento"
[[ "$(sql "SELECT count(*) FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE client_addr IS NOT NULL AND NOT ssl")" == 0 ]] || falla "hay conexiones a Postgres sin TLS"
[[ "$(sql "SELECT count(DISTINCT usename) FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE client_addr IS NOT NULL AND ssl AND usename IN ('fe_api', 'fe_worker', 'fe_wal')")" == 3 ]] || falla "faltan conexiones TLS a Postgres"
if docker compose exec -T fe-respaldo sh -c 'PGPASSWORD=x psql "host=postgres user=fe_api dbname=facturacion sslmode=disable" -c "SELECT 1"' >"${tmp}/pg" 2>&1; then falla "Postgres acepta conexiones sin TLS"; fi
grep -q 'no encryption' "${tmp}/pg" || falla "rechazo inesperado: $(cat "${tmp}/pg")"
for i in $(seq 1 30); do [[ "$(sql "SELECT count(*) FROM fe.artefactos WHERE contenido IS NOT NULL")" == 0 ]] && break; sleep 1; done
[[ "$(sql "SELECT count(*) FROM fe.artefactos WHERE contenido IS NOT NULL")" == 0 ]] || falla "el XML no se subió a MinIO por TLS"
[[ "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://localhost:18081/health)" == "308 https://localhost"* ]] || falla "HTTP no redirige a HTTPS"
[[ "$(api -o /dev/null -w '%{http_code}' https://localhost:18443/ready)" == 404 ]] || falla "/ready quedó público"
api -D - -o /dev/null https://localhost:18443/health | grep -qi '^strict-transport-security' || falla "sin HSTS"
mapfile -t ids < <(docker compose ps -q | grep -v "$(docker compose ps -q guardian)")
publica="$(docker inspect -f '{{$n := .Name}}{{range $p, $h := .NetworkSettings.Ports}}{{range $h}}{{$n}} {{end}}{{end}}' "${ids[@]}" | tr ' ' '\n' | sed '/^$/d' | sort -u)"
[[ "${publica}" == /fe-prod-prueba-fe-entrada-1 ]] || falla "publican puertos: ${publica}"
docker inspect -f '{{.Name}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}} {{.HostConfig.PidsLimit}} {{.HostConfig.Memory}} {{.Config.User}}' "${ids[@]}" \
  | awk '$2 != "false" || $3 != "true" || $4 != "[ALL]" || $5 != "[]" || $6 != "[no-new-privileges:true]" || $7 + 0 <= 0 || $8 + 0 <= 0 || $9 == "" || $9 ~ /^(0|root)(:|$)/ { print; mal = 1 } END { exit mal || NR < 15 }' || falla "contenedor sin endurecer"

for i in $(seq 1 30); do [[ -n "$(docker compose exec -T fe-vault-respaldo ls /vault/logs 2>/dev/null)" ]] && break; sleep 2; done

titulo "reinicio: Vault queda sellado, la API consulta pero no emite, y avisa"
docker compose restart vault >/dev/null 2>&1; sleep 3
if v status >/dev/null 2>&1; then falla "arrancó sin sellar"; fi
api -f -o /dev/null "https://localhost:18443/v1/documentos/${id}" || falla "la consulta no funciona con Vault sellado"
e="$(emitir dos)"; [[ "${e}" == 503 ]] || falla "con Vault sellado respondió ${e}"
# Mientras llega el aviso (~1,5 min): el respaldo se lleva la copia de Vault.
docker compose exec -T fe-respaldo respaldo respaldar >"${tmp}/resp" 2>&1 || falla "respaldo: $(cat "${tmp}/resp")"
correo() { docker compose exec -T fe-respaldo wget -qO- "http://mailpit:8025/api/v1/search?query=FeVaultSellado" 2>/dev/null | grep -q FIRING; }
for i in $(seq 1 60); do correo && break; sleep 3; done
correo || falla "no llegó el aviso de Vault sellado"
desbloquear "${tmp}/llaves.json"
for i in $(seq 1 30); do e="$(emitir dos)"; [[ "${e}" == 201 ]] && break; sleep 2; done
[[ "${e}" == 201 ]] || falla "tras desbloquear: ${e} $(cat "${tmp}/r")"

titulo "se pierde Vault y se recupera de la copia"
docker compose rm -sf vault >/dev/null 2>&1
docker compose exec -T guardian sh -c 'rm -rf /v/vault-data/*'
docker compose up -d --wait vault >/dev/null 2>&1 || falla "vault vacío no arranca"
iniciar "${tmp}/temporal.json"; desbloquear "${tmp}/temporal.json"; entrar "${tmp}/temporal.json"
docker compose --profile restaurar run --rm -T --entrypoint sh fe-restaurar -c \
  'respaldo vault >&2 && cat "$(ls /trabajo/vault/*.snap | tail -n 1)"' 2>"${tmp}/rv" \
  | docker compose exec -T vault sh -c 'cat > /tmp/v.snap && vault operator raft snapshot restore -force /tmp/v.snap; r=$?; rm -f /tmp/v.snap; exit $r' >"${tmp}/rs" 2>&1 \
  || falla "restaurar Vault: $(cat "${tmp}/rv" "${tmp}/rs")"
desbloquear "${tmp}/llaves.json"
# La copia es anterior a la rotación: como dice la guía, se configura otra vez.
entrar "${tmp}/llaves.json"
scripts/configurar-vault.sh >/dev/null 2>&1 || falla "no se pudo configurar el Vault recuperado"
for i in $(seq 1 45); do e="$(emitir tres)"; [[ "${e}" == 201 ]] && break; sleep 2; done
[[ "${e}" == 201 ]] || falla "tras recuperar Vault: ${e} $(cat "${tmp}/r")"
titulo "producción correcta: 4 facturas firmadas en Vault, TLS en todo y Vault recuperado"
