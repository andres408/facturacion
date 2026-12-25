#!/usr/bin/env bash
# Prueba del archivo de WAL (deploy/wal) en un proyecto aislado, en ~2 min:
# escribe sin parar, pierde Postgres sin aviso, restaura y mide lo perdido;
# comprueba la poda, la vuelta a una hora exacta, que un clúster vacío no pise el
# archivo del anterior y que un hueco en el WAL se detecte.
set -euo pipefail
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -p fe-wal-prueba -f "${raiz}/deploy/wal/docker-compose.prueba.yml")
titulo() { echo "==> $*"; }
falla() { echo "FALLO: $*" >&2; exit 1; }
WAL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fe-wal.XXXXXX")"; WAL_UID="$(id -u)"; WAL_GID="$(id -g)"
export WAL_DIR WAL_UID WAL_GID
limpiar() {
  local rc=$?
  [[ ${rc} -eq 0 ]] || "${compose[@]}" logs --no-color --tail 25 >&2 || true
  "${compose[@]}" --profile ordenes down --remove-orphans >/dev/null 2>&1 || true
  case "${WAL_DIR}" in */fe-wal.??????) rm -rf -- "${WAL_DIR}" ;; esac
}
trap limpiar EXIT
mkdir -m 0700 "${WAL_DIR}"/{pgdata,respaldos,cola}
printf 'postgres:x:%s:%s::/tmp:/bin/sh\n' "${WAL_UID}" "${WAL_GID}" > "${WAL_DIR}/passwd"
for n in postgres_password postgres_wal_password respaldo_clave; do
  od -An -tx1 -N 24 /dev/urandom | tr -d ' \n' > "${WAL_DIR}/${n}.txt"
done
sql() { "${compose[@]}" exec -T postgres psql -X -q -U facturacion -Atc "$1"; }
subido() { "${compose[@]}" exec -T fe-wal cat /tmp/ultima 2>/dev/null || echo 0; }
# Espera dos copias completas a partir de ahora.
esperar_copia() {
  local t i; t=$(( $(date +%s) + 3 ))
  for i in $(seq 1 40); do [[ "$(subido)" -gt "$t" ]] && return; sleep 1; done
  falla "fe-wal no copió el WAL en 40 s"
}
vaciar() { "${compose[@]}" rm -sf postgres >/dev/null 2>&1; find "${WAL_DIR}/pgdata" -mindepth 1 -delete; }

perder() { "${compose[@]}" kill -s KILL postgres >/dev/null 2>&1 || true; vaciar; sleep 4; }
listar() { "${compose[@]}" exec -T fe-wal wal listar; }
# Fuerza $1 copias base seguidas.
esperar_base() {
  local i antes n
  for n in $(seq 1 "$1"); do
    antes="$(listar | sed -n 1p)"
    "${compose[@]}" exec -T fe-wal rm -f /cola/.base /cola/.reintento
    for i in $(seq 1 40); do [[ "$(listar | sed -n 1p)" != "${antes}" ]] && break; sleep 1; done
    [[ "$(listar | sed -n 1p)" != "${antes}" ]] || falla "no hizo la copia base ${n}"
  done
  esperar_copia
}
restaurar() {
  "${compose[@]}" run --rm restaurar restaurar "$@" > "${WAL_DIR}/salida" 2>&1 || falla "restaurar $*: $(cat "${WAL_DIR}/salida")"
  "${compose[@]}" up -d --wait postgres >/dev/null 2>&1 || falla "no terminó la recuperación"
}

docker build -q -t facturacion/fe-wal:dev "${raiz}/deploy/wal" >/dev/null
titulo "archivar"
"${compose[@]}" up -d --wait postgres >/dev/null 2>&1 || falla "Postgres no arrancó"
"${compose[@]}" run --rm preparar >/dev/null 2>&1 || falla "wal preparar"
"${compose[@]}" up -d fe-wal >/dev/null 2>&1
sql "CREATE TABLE t (n bigserial PRIMARY KEY, en timestamptz NOT NULL DEFAULT clock_timestamp(), relleno text)"
esperar_copia
sql "INSERT INTO t (relleno) SELECT repeat(md5(g::text), 20) FROM generate_series(1, 60000) g"  # varios segmentos
if grep -rqaE 'SELECT|relleno|CREATE' "${WAL_DIR}/respaldos"; then falla "el WAL no está cifrado"; fi

titulo "perder Postgres mientras escribe"
("${compose[@]}" exec -T postgres sh -c 'while :; do psql -X -q -U facturacion -c "INSERT INTO t (relleno) VALUES (0)" || exit; echo; sleep 0.05; done' 2>/dev/null | wc -l > "${WAL_DIR}/escritas") & escritor=$!
esperar_copia
"${compose[@]}" kill -s KILL postgres >/dev/null 2>&1
fin=$(date +%s); wait "${escritor}" || true
escritas=$(( 60000 + $(cat "${WAL_DIR}/escritas") ))
vaciar
sleep 5  # fe-wal sube lo que ya tenía en la cola
"${compose[@]}" stop fe-wal >/dev/null 2>&1
"${compose[@]}" run --rm restaurar 2>&1 | grep -v Container
"${compose[@]}" up -d --wait postgres >/dev/null 2>&1 || falla "no terminó la recuperación"
quedan="$(sql "SELECT count(*) FROM t")"
echo "confirmadas ${escritas}, recuperadas ${quedan}; última: $(( fin - $(sql "SELECT floor(extract(epoch FROM max(en)))::bigint FROM t") )) s antes de la caída"
[[ "${quedan}" -ge $(( escritas - 2 )) ]] || falla "se perdieron $(( escritas - quedan )) filas"

vieja="$("${compose[@]}" run --rm restaurar listar 2>/dev/null | sed -n 1p)"

titulo "seguir archivando la base restaurada, con su propia generación"
sql "SELECT pg_create_physical_replication_slot('fe_wal')" >/dev/null  # ranura creada y nunca usada
"${compose[@]}" up -d fe-wal >/dev/null 2>&1
esperar_copia
sql "INSERT INTO t (relleno) VALUES ('después de restaurar')"
esperar_base 3  # con FE_WAL_BASES=2: poda copias, WAL y la generación anterior
[[ "$(listar | wc -l)" == 2 ]] || falla "no podó las copias base: $(listar)"
if listar | grep -qF "${vieja%%/*}"; then falla "no borró la generación anterior"; fi
antes="$(listar | sed -n 1p)"  # si el destino cambia, copia base sin esperar 24 h
"${compose[@]}" exec -T fe-wal sh -c 'echo otro > /cola/.destino'
for i in $(seq 1 40); do [[ "$(listar | sed -n 1p)" != "${antes}" ]] && break; sleep 1; done
[[ "$(listar | sed -n 1p)" != "${antes}" ]] || falla "no hizo copia base al cambiar el destino"
sql "INSERT INTO t (relleno) VALUES ('después de podar')"
esperar_copia
perder; "${compose[@]}" stop fe-wal >/dev/null 2>&1
restaurar
[[ "$(sql "SELECT count(*) FROM t WHERE relleno LIKE 'después de %'")" == 2 ]] || falla "faltan datos posteriores a la primera restauración"

titulo "volver a una hora exacta"
"${compose[@]}" up -d fe-wal >/dev/null 2>&1
esperar_base 1
sql "INSERT INTO t (relleno) VALUES ('antes')"
sleep 1; hora="$(TZ=America/Bogota date '+%Y-%m-%d %H:%M:%S-05')"; sleep 2
sql "INSERT INTO t (relleno) VALUES ('error humano')"
esperar_copia
buena="$(listar | sed -n 1p)"

titulo "un clúster nuevo y vacío no pisa el archivo del anterior"
perder
"${compose[@]}" up -d --wait postgres >/dev/null 2>&1 || falla "clúster nuevo"
"${compose[@]}" run --rm preparar >/dev/null 2>&1
# Solo la copia que hace por sí mismo: con otra más borraría la anterior.
for i in $(seq 1 40); do [[ "$(listar | sed -n 1p)" != "${buena}" ]] && break; sleep 1; done
esperar_copia
[[ "$(listar | sed -n 1p)" != "${buena}" ]] || falla "no hizo copia del clúster nuevo"
perder; "${compose[@]}" stop fe-wal >/dev/null 2>&1
if "${compose[@]}" run --rm restaurar restaurar "${hora}" > "${WAL_DIR}/salida" 2>&1; then falla "debía pedir la copia"; fi
grep -q 'más de una generación' "${WAL_DIR}/salida" || falla "$(cat "${WAL_DIR}/salida")"
restaurar "${buena}" "${hora}"
[[ "$(sql "SELECT relleno FROM t ORDER BY n DESC LIMIT 1")" == antes ]] || falla "no quedó en la hora pedida (${hora})"

titulo "un hueco en el WAL se detecta"
perder
falta="$("${compose[@]}" run --rm --entrypoint sh restaurar -c 'export RCLONE_CONFIG="" RCLONE_CONFIG_CIFRADO_TYPE=crypt RCLONE_CONFIG_CIFRADO_REMOTE=/respaldos/wal
  RCLONE_CONFIG_CIFRADO_PASSWORD="$(rclone obscure - < /run/secrets/respaldo_clave)"; export RCLONE_CONFIG_CIFRADO_PASSWORD
  s="${1##*-}"; rclone deletefile "cifrado:${1%%/*}/wal/${s%.tar.gz}.gz" && echo borrado' sh "${buena}" 2>/dev/null)"
[[ "${falta}" == *borrado* ]] || falla "no se pudo preparar el hueco"
if "${compose[@]}" run --rm restaurar restaurar "${buena}" > "${WAL_DIR}/salida" 2>&1; then falla "aceptó un hueco"; fi
grep -q HUECO "${WAL_DIR}/salida" || falla "$(cat "${WAL_DIR}/salida")"
titulo "archivo de WAL correcto"
