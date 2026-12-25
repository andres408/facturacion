#!/usr/bin/env bash
# Prueba de respaldo y restauración, de punta a punta y con datos ficticios.
#
#   scripts/probar-restauracion.sh              # compila las imágenes de prueba
#   scripts/probar-restauracion.sh --sin-build  # reutiliza fe-carga/*:carga
#
# En un proyecto aislado (`fe-restauracion`, todo en tmpfs, sin puertos):
# 1. emite facturas con el worker y otras sin él (su XML solo está en la base);
# 2. respalda con los usuarios de solo lectura y emite más facturas;
# 3. pierde Postgres y restaura: todas las tablas deben quedar idénticas, la
#    auditoría íntegra y lo emitido después del respaldo, detectado;
# 4. adelanta el consecutivo y emite: el número no se repite;
# 5. pierde solo MinIO y repone los objetos;
# 6. pierde Postgres y MinIO y restaura: cada XML se descarga y verifica.
# No toca el stack de desarrollo ni sus volúmenes.
set -euo pipefail

raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -p fe-restauracion -f "${raiz}/deploy/carga/docker-compose.carga.yml"
         -f "${raiz}/deploy/respaldo/docker-compose.prueba.yml" --profile respaldo --profile k6)
aleatorio() { od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'; }
titulo() { echo "==> $*"; }
falla() { echo "FALLO: $*" >&2; exit 1; }

secretos="$(mktemp -d "${TMPDIR:-/tmp}/fe-restauracion.XXXXXX")"
limpiar() {
  local rc=$?
  if [[ ${rc} -ne 0 ]]; then "${compose[@]}" logs --no-color --tail 30 fe-api fe-worker postgres >&2 2>&1 || true; fi
  "${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true
  case "${secretos}" in
    */fe-restauracion.??????) [[ -d "${secretos}" ]] && rm -rf -- "${secretos}" ;;
  esac
}
trap limpiar EXIT
export FE_CARGA_SECRETOS="${secretos}" FE_CARGA_RESULTADOS="${secretos}/resultados"
FE_CARGA_UID="$(id -u)"; FE_CARGA_GID="$(id -g)"
export FE_CARGA_UID FE_CARGA_GID
export FE_CARGA_PG_MEM=1G FE_CARGA_MINIO_MEM=1G

umask 022
escribir() { printf '%s' "$2" > "${secretos}/$1.txt"; }
for n in postgres_password postgres_migrador_password postgres_api_password postgres_worker_password \
         postgres_respaldo_password minio_root_password minio_app_password minio_respaldo_password; do
  escribir "${n}" "$(aleatorio 24)"
done
escribir fe_pii_clave "$(aleatorio 32)"
escribir respaldo_clave "$(aleatorio 32)"
escribir minio_root_user "fe-raiz-$(aleatorio 4)"
escribir minio_app_user fe-app
escribir minio_respaldo_user fe-respaldo
token="fe_prueba_$(aleatorio 24)"
escribir fe_api_token "${token}"
escribir fe_api_claves "erp-prueba 900000001 $(printf '%s' "${token}" | sha256sum | cut -d' ' -f1)"
: > "${secretos}/sembrar-extra.sql"
mkdir -p "${secretos}"/{resultados,ancla,respaldos} "${secretos}/fe-secretos"/{software-carga,rango-carga}
printf '%s' "00000000-0000-4000-8000-$(aleatorio 6)" > "${secretos}/fe-secretos/software-carga/software_id.txt"
printf '%s' "$(( 10000 + 0x$(aleatorio 2) ))" > "${secretos}/fe-secretos/software-carga/pin.txt"
printf '%s' "prueba-$(aleatorio 16)" > "${secretos}/fe-secretos/rango-carga/clave_tecnica.txt"
chmod 0755 "${secretos}"
find "${secretos}/fe-secretos" -type d -exec chmod 0700 {} +
find "${secretos}/fe-secretos" -type f -exec chmod 0600 {} +

docker build -q -t facturacion/fe-respaldo:dev "${raiz}/deploy/respaldo" >/dev/null
if [[ "${1:-}" != "--sin-build" ]]; then
  for bin in fe-api fe-worker; do
    titulo "imagen fe-carga/${bin}:carga"
    docker build -q --build-arg BIN="${bin}" --build-arg FEATURES=carga \
      --build-arg JOBS="${FE_BUILD_JOBS:-${FE_CI_CPUS:-$(( ($(nproc) + 1) / 2 ))}}" \
      -t "fe-carga/${bin}:carga" "${raiz}" >/dev/null
  done
fi

sql() { "${compose[@]}" exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U facturacion -d facturacion -Atc "$1"; }
# $1: prefijo de las llaves de idempotencia. ~10 facturas.
emitir() {
  "${compose[@]}" run --rm --no-deps -e FE_CARGA_RPS=4 -e FE_CARGA_DURACION=2s -e FE_CARGA_CALENTAMIENTO=2s \
    -e FE_CARGA_CORRIDA="$1" k6 run --quiet --no-thresholds /carga/emitir.js >/dev/null 2>&1 \
    || falla "k6 no pudo emitir"
}
drenar() {
  local i
  for i in $(seq 1 60); do
    [[ "$(sql "SELECT (SELECT count(*) FROM fe.outbox WHERE completado_en IS NULL) + (SELECT count(*) FROM fe.artefactos WHERE subido_en IS NULL)")" == 0 ]] && return
    sleep 1
  done
  falla "el worker no terminó en 60 s"
}
# Contenido de todas las tablas del esquema.
huella() {
  local t
  # Los contadores de archivos y eventos se adelantan a propósito.
  for t in $(sql "SELECT table_name FROM information_schema.tables WHERE table_schema = 'fe' AND table_type = 'BASE TABLE' AND table_name NOT IN ('consecutivos_archivo', 'consecutivos_evento') ORDER BY 1"); do
    echo "${t} $(sql "SELECT count(*) || ' ' || coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '-') FROM fe.${t} t")"
  done
}
orden() { "${compose[@]}" run --rm --no-deps "$@" 2>&1; }
# $1: texto esperado del error; el resto, la orden que debe fallar.
debe_fallar() {
  local esperado="$1" salida; shift
  if salida="$(orden "$@")"; then falla "debía fallar: $*"; fi
  grep -q "${esperado}" <<< "${salida}" || falla "$* falló por otra causa: ${salida}"
}
archivos_antes=0
# Opcional: $1 destino y $2 nombre del respaldo.
restaurar() {
  "${compose[@]}" up -d --wait postgres minio >/dev/null 2>&1
  "${compose[@]}" run --rm --no-deps fe-migrar >/dev/null 2>&1 || falla "fe-api --migrar"
  "${compose[@]}" run --rm --no-deps -e FE_RESPALDO_DESTINO="${1:-/respaldos}" restaurar restaurar "${2:-}" 2>&1 | tee "${secretos}/salida.txt"
  huella > "${secretos}/despues.txt"
  diff "${secretos}/antes.txt" "${secretos}/despues.txt" || falla "la base restaurada no es idéntica"
  [[ "$(sql "SELECT sum(ultimo) - 100000 * count(*) FROM fe.consecutivos_archivo")" == "${archivos_antes}" ]] \
    || falla "no se adelantaron los nombres de archivo"
  "${compose[@]}" run --rm --no-deps fe-migrar >/dev/null 2>&1 || falla "fe-api --migrar tras restaurar"
}

titulo "emitir con el worker"
"${compose[@]}" up -d --wait fe-api fe-worker >/dev/null 2>&1 || falla "no arrancó el proyecto"
"${compose[@]}" run --rm --no-deps minio-respaldo >/dev/null 2>&1 || falla "usuario de respaldo de MinIO"
emitir a; drenar
titulo "emitir sin el worker (XML solo en la base)"
"${compose[@]}" stop fe-worker >/dev/null 2>&1
emitir b
[[ "$(sql "SELECT count(*) FROM fe.artefactos WHERE contenido IS NOT NULL")" -gt 0 ]] || falla "no quedó XML en la base"
"${compose[@]}" stop fe-api >/dev/null 2>&1
huella > "${secretos}/antes.txt"
respaldados="$(sql "SELECT count(*) FROM fe.documentos")"
archivos_antes="$(sql "SELECT sum(ultimo) FROM fe.consecutivos_archivo")"

titulo "respaldar ${respaldados} facturas"
"${compose[@]}" run --rm --no-deps respaldo respaldar
if grep -rqaE 'PGDMP|<Invoice|SETP' "${secretos}/respaldos"; then falla "el respaldo no está cifrado"; fi
debe_fallar "ya tiene datos" restaurar restaurar
debe_fallar "ermission denied\|read-only" --entrypoint /bin/sh respaldo -c \
  'export PGPASSWORD="$(cat /run/secrets/postgres_respaldo_password)"; psql -h postgres -U fe_respaldo -d facturacion -c "SET default_transaction_read_only = off" -c "DELETE FROM fe.outbox"'
titulo "un almacén vacío se avisa y no impide respaldar la base"
orden -e FE_RESPALDO_DESTINO=/respaldos/otro -e FE_S3_BUCKET=vacio respaldo respaldar > "${secretos}/salida.txt" \
  || falla "no respaldó la base sin los objetos"
grep -q '^.*FALTAN [1-9]' "${secretos}/salida.txt" || falla "no avisó de los objetos que faltan"
[[ "$(orden -e FE_RESPALDO_DESTINO=/respaldos/otro respaldo listar | grep -c dump)" == 1 ]] || falla "no quedó el volcado"

# Destino con un volcado de ahora y, más adelante, XML posteriores a él.
posterior=/respaldos/otro/posterior
orden -e FE_RESPALDO_DESTINO="${posterior}" respaldo respaldar >/dev/null || falla "respaldo en ${posterior}"
primero="$(orden -e FE_RESPALDO_DESTINO="${posterior}" respaldo listar | grep -o '[0-9TZ]*-[0-9]*-[0-9]*\.dump')"

titulo "emitir después del respaldo y perder Postgres"
"${compose[@]}" up -d --wait --no-deps fe-api fe-worker >/dev/null 2>&1
emitir c; drenar
ultimo="$(sql "SELECT max(consecutivo) FROM fe.documentos")"
perdidas=$(( $(sql "SELECT count(*) FROM fe.documentos") - respaldados ))
"${compose[@]}" rm -sf fe-api fe-worker postgres >/dev/null 2>&1
"${compose[@]}" up -d --wait postgres >/dev/null 2>&1
"${compose[@]}" run --rm --no-deps fe-migrar >/dev/null 2>&1 || falla "fe-api --migrar"
titulo "ni la base vacía ni un volcado cortado hacen daño"
debe_fallar "menos que el último respaldo" respaldo respaldar
volcado="$(find "${secretos}/respaldos" -path "${secretos}/respaldos/otro" -prune -o -type f -size +20k -printf '%s %p\n' | sort -rn | sed -n 1p | cut -d' ' -f2-)"
cp -- "${volcado}" "${secretos}/volcado"
truncate -s -5000 "${volcado}"
if orden restaurar restaurar > "${secretos}/salida.txt"; then falla "restauró un volcado cortado"; fi
grep -q 'restaurando' "${secretos}/salida.txt" || falla "el volcado cortado falló por otra causa"
if grep -q 'base restaurada' "${secretos}/salida.txt"; then falla "el volcado cortado llegó a la base"; fi
[[ "$(sql "SELECT count(*) FROM fe.emisores")" == 0 ]] || falla "el volcado cortado dejó datos"
cat "${secretos}/volcado" > "${volcado}"
titulo "restaurar Postgres"
restaurar
[[ "$(grep -c '^emitido-sin-registro' "${secretos}/salida.txt")" == "${perdidas}" ]] \
  || falla "no detectó las ${perdidas} facturas emitidas después del respaldo"
grep -q "SETP${ultimo}" "${secretos}/salida.txt" || falla "no informó el último número emitido"

titulo "adelantar el consecutivo y emitir"
rango="$(sql "SELECT id FROM fe.rangos_numeracion")"
"${compose[@]}" run --rm --no-deps restaurar avanzar "${rango}" "$(( ultimo + 1 ))"
"${compose[@]}" up -d --wait --no-deps fe-api fe-worker >/dev/null 2>&1
emitir d; drenar
[[ "$(sql "SELECT min(consecutivo) FROM fe.documentos WHERE consecutivo > (SELECT max(consecutivo) FROM (SELECT consecutivo FROM fe.documentos ORDER BY consecutivo LIMIT ${respaldados}) x)")" == "$(( ultimo + 1 ))" ]] \
  || falla "el número siguiente no es $(( ultimo + 1 ))"
"${compose[@]}" exec -T fe-worker /usr/local/bin/servicio auditoria >/dev/null || falla "auditoría alterada"
[[ "$(sql "SELECT count(*) FROM fe.auditoria WHERE tipo = 'rango.avanzado'")" == 1 ]] || falla "avanzar no quedó auditado"

orden -e FE_RESPALDO_DESTINO="${posterior}" respaldo respaldar >/dev/null || falla "segundo respaldo en ${posterior}"
perdidas=$(( perdidas + $(sql "SELECT count(*) FROM fe.documentos") - respaldados ))

titulo "perder solo MinIO"
"${compose[@]}" stop fe-api fe-worker >/dev/null 2>&1
"${compose[@]}" rm -sf minio >/dev/null 2>&1
"${compose[@]}" up -d --wait minio >/dev/null 2>&1
"${compose[@]}" run --rm --no-deps minio-init >/dev/null 2>&1 || falla "minio-init"
# Lo emitido después del respaldo no está en él: debe decirlo y reponer el resto.
debe_fallar "faltan objetos" restaurar restaurar-objetos
# Vuelve a fallar por los que faltan, pero ya no queda nada por reponer.
segunda="$(orden restaurar restaurar-objetos || true)"
[[ "${segunda}" == *'objetos por reponer: 0;'* ]] || falla "no repuso los objetos en la primera pasada"
# En docker-compose.yml este usuario también lo crea minio-init.
"${compose[@]}" run --rm --no-deps minio-respaldo >/dev/null 2>&1 || falla "usuario de respaldo de MinIO"
# Con documentos perdidos para siempre, la base se sigue respaldando (aparte:
# el paso siguiente restaura el primer respaldo).
orden -e FE_RESPALDO_DESTINO=/respaldos/otro respaldo respaldar > "${secretos}/salida.txt" \
  || falla "tras perder objetos no respaldó la base: $(cat "${secretos}/salida.txt")"
grep -q 'FALTAN [1-9]' "${secretos}/salida.txt" || falla "no avisó de los objetos perdidos: $(cat "${secretos}/salida.txt")"

titulo "perder Postgres y MinIO"
"${compose[@]}" rm -sf fe-api fe-worker postgres minio >/dev/null 2>&1
"${compose[@]}" up -d --wait minio >/dev/null 2>&1
"${compose[@]}" run --rm --no-deps minio-init >/dev/null 2>&1 || falla "minio-init"
# Un volcado anterior a parte de los XML del respaldo: debe listarlos.
restaurar "${posterior}" "${primero}"
[[ "$(grep -c '^emitido-sin-registro' "${secretos}/salida.txt")" == "${perdidas}" ]] \
  || falla "no detectó las ${perdidas} facturas posteriores al volcado"
"${compose[@]}" up -d --wait --no-deps fe-api fe-worker >/dev/null 2>&1
"${compose[@]}" exec -T fe-worker /usr/local/bin/servicio auditoria >/dev/null || falla "auditoría alterada"
# La API verifica el SHA-256 de cada XML al servirlo.
sql "SELECT id FROM fe.documentos ORDER BY id" > "${secretos}/resultados/ids"
leidos="$("${compose[@]}" run --rm --no-deps --entrypoint /bin/sh -v "${secretos}/fe_api_token.txt:/token:ro" metricas -ec '
  n=0
  while read -r id; do
    wget -qO- --header "Authorization: Bearer $(cat /token)" "http://fe-api:8080/v1/documentos/${id}/xml" | grep -q "<Invoice" && n=$((n + 1))
  done < /resultados/ids
  echo "$n"' 2>/dev/null)"
[[ "${leidos}" == "${respaldados}" ]] || falla "solo se leyeron ${leidos} de ${respaldados} XML"
titulo "restauración correcta: ${respaldados} facturas, sus XML y la auditoría"
