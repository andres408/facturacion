#!/bin/sh
# Archivo continuo de WAL de Postgres, cifrado, y restauración a un instante.
#
#   wal programar           recibe WAL, lo copia cada FE_WAL_SEGUNDOS y hace una
#                           copia base cada FE_WAL_BASE_HORAS
#   wal preparar            crea el rol de replicación (credencial de administrador)
#   wal listar              copias base disponibles
#   wal restaurar [copia] [hora]
#                           deja en /pgdata (vacío) una copia base (la última) y el
#                           WAL hasta el final, o hasta `hora` ("2026-12-24 10:30:00-05")
#   wal salud               falla si la última copia tiene más de 5 minutos
#
# Complementa a deploy/respaldo (volcado lógico y objetos); no lo reemplaza.
#
# Generaciones: cada vez que Postgres no tiene la ranura (primera vez, base
# restaurada o clúster nuevo) el archivo sigue en otra carpeta, con sus copias
# base y su WAL. Así una historia nunca pisa ni poda a otra. Las anteriores se
# borran cuando la actual ya tiene FE_WAL_BASES copias.
#   <generación>/base/<fecha>-<segmento inicial>.tar.gz
#   <generación>/wal/<segmento>.gz
#
# El WAL lleva los datos de toda la base: siempre sale cifrado (rclone crypt).
set -eu -o pipefail
umask 077

falla() { echo "ERROR: $*" >&2; exit 1; }
aviso() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
leer() { tr -d '\r\n' < "$1"; }

: "${FE_WAL_DESTINO:=/respaldos/wal}"  # cualquier ruta de rclone
: "${FE_WAL_SEGUNDOS:=30}"
: "${FE_WAL_BASE_HORAS:=24}"
: "${FE_WAL_BASES:=7}"
COLA=/cola
SLOT=fe_wal
SEG='[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]'
SEG="${SEG}${SEG}${SEG}"

export RCLONE_CONFIG="${FE_RESPALDO_RCLONE_ARCHIVO:-}" RCLONE_LOG_LEVEL=ERROR RCLONE_CONFIG_CIFRADO_TYPE=crypt
export RCLONE_CONFIG_CIFRADO_REMOTE="${FE_WAL_DESTINO}"
if [ -n "${FE_RESPALDO_CLAVE_ARCHIVO:-}" ]; then
  RCLONE_CONFIG_CIFRADO_PASSWORD="$(leer "${FE_RESPALDO_CLAVE_ARCHIVO}" | rclone obscure -)"
  export RCLONE_CONFIG_CIFRADO_PASSWORD
fi
if [ -n "${FE_PG_CLAVE_ARCHIVO:-}" ]; then
  printf '*:*:*:*:%s\n' "$(leer "${FE_PG_CLAVE_ARCHIVO}")" > /tmp/.pgpass
  export PGPASSFILE=/tmp/.pgpass PGHOST="${FE_PG_HOST:?}" PGUSER="${FE_PG_USUARIO:?}"
  export PGDATABASE=postgres PGCONNECT_TIMEOUT=10 PGSSLMODE="${FE_PG_SSLMODE:-verify-full}"
  [ -z "${FE_PG_CA_ARCHIVO:-}" ] || export PGSSLROOTCERT="${FE_PG_CA_ARCHIVO}"
fi

sql() { psql -X -q -w -v ON_ERROR_STOP=1 -At "$@"; }
# <generación>/base/<copia>, de la más reciente a la más antigua.
bases() {
  rclone mkdir cifrado:
  rclone lsf -R --files-only --include '/*/base/*.tar.gz' cifrado: | awk -F/ '{ print $3 "/" $0 }' | sort -r | cut -d/ -f2-
}
generacion() { cat "${COLA}/.generacion" 2>/dev/null || true; }

preparar() {
  # La contraseña no pasa por argumentos: psql la lee del archivo.
  sql <<'S'
\set clave `cat /run/secrets/postgres_wal_password`
SELECT 'CREATE ROLE fe_wal' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fe_wal') \gexec
ALTER ROLE fe_wal LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS CONNECTION LIMIT 5 PASSWORD :'clave';
S
  aviso "rol fe_wal listo"
}

# Copia los segmentos completos (y los borra de la cola) y el que está a medias.
subir() {
  g="$(generacion)"
  [ -n "${g}" ] || return 0
  for f in "${COLA}"/${SEG} "${COLA}"/*.history; do
    [ -f "${f}" ] || continue
    n="${f##*/}"
    gzip -1 -c "${f}" | rclone rcat "cifrado:${g}/wal/${n}.gz.tmp"
    rclone moveto "cifrado:${g}/wal/${n}.gz.tmp" "cifrado:${g}/wal/${n}.gz"
    rclone deletefile "cifrado:${g}/wal/${n}.partial.gz" 2>/dev/null || true
    rm -f "${f}"
  done
  for f in "${COLA}"/${SEG}.partial; do
    [ -f "${f}" ] || continue
    n="${f##*/}"
    # Sin cambios desde la última copia: nada que subir.
    suma="$(sha256sum < "${f}")"
    [ "${n} ${suma}" != "$(cat /tmp/parcial 2>/dev/null)" ] || continue
    gzip -1 -c "${f}" | rclone rcat "cifrado:${g}/wal/${n}.gz.tmp"
    rclone moveto "cifrado:${g}/wal/${n}.gz.tmp" "cifrado:${g}/wal/${n}.gz"
    echo "${n} ${suma}" > /tmp/parcial
  done
}

base() {
  g="$(generacion)"
  rclone delete --include '*.tmp' "cifrado:${g}/base" 2>/dev/null || true
  inicio="$(sql -c 'SELECT pg_walfile_name(pg_current_wal_lsn())')"
  nombre="${g}/base/$(date -u +%Y%m%dT%H%M%SZ)-${inicio}.tar.gz"
  pg_basebackup -w -D - -F tar -X none -c fast 2>/tmp/base.log | gzip -1 | rclone rcat "cifrado:${nombre}.tmp" || {
    cat /tmp/base.log >&2
    rclone deletefile "cifrado:${nombre}.tmp" 2>/dev/null || true
    falla "la copia base falló; se reintenta en 15 min"
  }
  rclone moveto "cifrado:${nombre}.tmp" "cifrado:${nombre}"
  aviso "copia base ${nombre}"
  # Antes de podar: si la poda falla, no hay que repetir la copia.
  date +%s > "${COLA}/.base"
  rm -f "${COLA}/.reintento"
  podar
}

# Conserva las últimas copias base de esta generación y el WAL desde la primera.
podar() {
  bases | sed -n "s|^${g}/base/||p" > /tmp/copias
  sed "1,${FE_WAL_BASES}d" /tmp/copias | while IFS= read -r b; do rclone deletefile "cifrado:${g}/base/${b}"; done
  desde="$(sed -n "1,${FE_WAL_BASES}p" /tmp/copias | sed 's/.*-//; s/\.tar\.gz$//' | sort | sed -n 1p)"
  [ "${#desde}" = 24 ] || falla "nombre de copia base inesperado: no se poda"
  rclone lsf --files-only "cifrado:${g}/wal" \
    | awk -v d="${desde}" '/^[0-9A-F]+(\.partial)?\.gz$/ && substr($0, 1, 24) < d' > /tmp/viejos
  while IFS= read -r w; do rclone deletefile "cifrado:${g}/wal/${w}"; done < /tmp/viejos
  if [ "$(wc -l < /tmp/copias)" -ge "${FE_WAL_BASES}" ]; then
    # Los nombres son fechas: solo las anteriores a la actual.
    rclone lsf --dirs-only cifrado: | sed 's|/$||' | awk -v g="${g}" '/^[0-9]+T[0-9]+Z$/ && $0 < g' > /tmp/viejos
    while IFS= read -r v; do aviso "se borra la generación ${v}"; rclone purge "cifrado:${v}"; done < /tmp/viejos
  fi
}

# Sin ranura, o con WAL ya descartado, hay un hueco: generación nueva.
ranura() {
  estado="$(sql -c "SELECT coalesce(max(wal_status), 'falta') FROM pg_replication_slots WHERE slot_name = '${SLOT}'")"
  case "${estado}" in
    reserved|extended|unreserved) [ -z "$(generacion)" ] || return 0 ;;
    lost|falta) ;;
    *) falla "estado de la ranura desconocido: ${estado}" ;;
  esac
  pkill pg_receivewal 2>/dev/null || true
  sleep 1
  subir # lo que quede es de la generación anterior
  if [ "${estado}" != falta ]; then
    aviso "la ranura no sirve (${estado}): se recrea" >&2
    sql -c "SELECT pg_drop_replication_slot('${SLOT}')" >/dev/null
  fi
  rm -f "${COLA}"/* "${COLA}/.generacion" "${COLA}/.base" "${COLA}/.reintento"
  # Una ranura creada pero nunca usada también sale como `falta`.
  pg_receivewal -w -S "${SLOT}" --create-slot --if-not-exists
  date -u +%Y%m%dT%H%M%SZ > "${COLA}/.generacion"
  aviso "generación $(generacion)"
}

ciclo() {
  # Antes de hablar con Postgres: si se cayó, lo recibido se guarda ya.
  subir
  ranura
  pgrep pg_receivewal >/dev/null || { pg_receivewal -w -S "${SLOT}" -D "${COLA}" --synchronous --no-loop & sleep 2; }
  pgrep pg_receivewal >/dev/null || falla "pg_receivewal no arranca"
  subir
  activa="$(sql -c "SELECT active FROM pg_replication_slots WHERE slot_name = '${SLOT}'")"
  [ "${activa}" = t ] || falla "Postgres no está enviando WAL"
  date +%s > /tmp/ultima
  cat > /tmp/web/.metrics <<M
# HELP fe_wal_ultima_copia_segundos Hora de la última copia de WAL sin errores.
# TYPE fe_wal_ultima_copia_segundos gauge
fe_wal_ultima_copia_segundos $(cat /tmp/ultima)
# HELP fe_wal_ultima_base_segundos Hora de la última copia base.
# TYPE fe_wal_ultima_base_segundos gauge
fe_wal_ultima_base_segundos $(cat "${COLA}/.base" 2>/dev/null || echo 0)
M
  mv /tmp/web/.metrics /tmp/web/metrics
  # Al final: si la copia base falla, el WAL se sigue copiando.
  # Destino nuevo (ruta o configuración de rclone): allí todavía no hay copia base.
  destino="${FE_WAL_DESTINO}"
  [ ! -s "${RCLONE_CONFIG:-/dev/null}" ] || destino="${destino} $(sha256sum < "${RCLONE_CONFIG}")"
  if [ "$(cat "${COLA}/.destino" 2>/dev/null || true)" != "${destino}" ]; then
    rm -f "${COLA}/.base" "${COLA}/.reintento"
    printf '%s' "${destino}" > "${COLA}/.destino"
  fi
  ahora="$(date +%s)"
  hecha="$(cat "${COLA}/.base" 2>/dev/null || echo 0)"
  reintento="$(cat "${COLA}/.reintento" 2>/dev/null || echo 0)"
  if [ "${ahora}" -ge $((hecha + FE_WAL_BASE_HORAS * 3600)) ] && [ "${ahora}" -ge "${reintento}" ]; then
    echo $((ahora + 900)) > "${COLA}/.reintento"
    base
  fi
}

programar() {
  mkdir -p /tmp/web
  env -i PATH="${PATH}" RCLONE_CONFIG="" rclone serve http /tmp/web --addr 0.0.0.0:9467 --read-only --dir-cache-time 1s &
  # Al parar, lo ya recibido no se queda en la cola.
  trap 'pkill pg_receivewal 2>/dev/null || true; sleep 1; "$0" subir; exit 0' TERM INT
  while :; do
    # Proceso aparte: `set -e` no actúa dentro de una condición.
    "$0" ciclo || aviso "fallo al archivar WAL" >&2
    sleep "${FE_WAL_SEGUNDOS}" & wait $!
  done
}

# Segmento siguiente en la misma línea de tiempo (segmentos de 16 MB).
siguiente() {
  n=$(( 0x$(echo "$1" | cut -c9-16) * 256 + 0x$(echo "$1" | cut -c17-24) + 1 ))
  printf '%s%08X%08X\n' "$(echo "$1" | cut -c1-8)" $((n / 256)) $((n % 256))
}

# El WAL debe ser continuo desde la copia base: ante un hueco Postgres se
# detendría ahí y arrancaría como si nada.
comprobar_wal() {
  d=/pgdata/restaurar-wal
  s="${1##*-}"; s="${s%.tar.gz}"
  ultimo="$(ls "${d}" | sed -n 's/^\([0-9A-F]\{24\}\)\.gz$/\1/p' | sort | sed -n '$p')"
  while [ -f "${d}/${s}.gz" ] && gzip -t "${d}/${s}.gz"; do
    [ "${s}" != "${ultimo}" ] || { aviso "WAL continuo hasta ${s}"; return 0; }
    s="$(siguiente "${s}")"
  done
  aviso "HUECO en el WAL: falta o está dañado ${s}; el último es ${ultimo:-ninguno}" >&2
  [ "${FE_WAL_ACEPTAR_HUECO:-}" = 1 ] || falla "para restaurar solo hasta el hueco, vacíe /pgdata y repita con FE_WAL_ACEPTAR_HUECO=1"
}

restaurar() {
  b=""; hora=""
  for a in "$@"; do
    case "${a}" in
      */base/*.tar.gz) b="${a}" ;;
      # Hora de Colombia, como en todo el proyecto.
      [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9]-05) hora="${a}" ;;
      *) falla "argumento inválido: use una copia de 'wal listar' o 'AAAA-MM-DD HH:MM:SS-05'" ;;
    esac
  done
  [ -z "$(ls -A /pgdata)" ] || falla "/pgdata no está vacío"
  bases > /tmp/copias
  if [ -z "${b}" ]; then
    # Con más de una historia, la última puede ser una base vacía: se elige.
    if [ "$(cut -d/ -f1 /tmp/copias | sort -u | wc -l)" -gt 1 ]; then
      cat /tmp/copias >&2
      falla "hay más de una generación: indique la copia base"
    fi
    corte=99999999T999999Z
    if [ -n "${hora}" ]; then
      corte="$(( $(date -u -d "${hora%-05}" +%s) + 5 * 3600 ))"
      corte="$(date -u -d "@${corte}" +%Y%m%dT%H%M%SZ)"
    fi
    b="$(awk -F/ -v c="${corte}" 'substr($3, 1, 16) <= c' /tmp/copias | sed -n 1p)"
  fi
  [ -n "${b}" ] && grep -qxF "${b}" /tmp/copias || falla "no hay una copia base que sirva; vea 'wal listar'"
  aviso "copia base ${b}"
  rclone cat "cifrado:${b}" | gunzip | tar -x -o -f - -C /pgdata
  # Restos de una restauración anterior, que la copia base arrastra: una hora
  # de corte vieja recortaría datos.
  rm -rf /pgdata/restaurar-wal
  sed -i '/^restore_command *=/d; /^recovery_target/d' /pgdata/postgresql.auto.conf
  mkdir /pgdata/restaurar-wal
  rclone copy "cifrado:${b%%/*}/wal" /pgdata/restaurar-wal --exclude '*.tmp'
  # El último segmento, a medias, sirve hasta donde se copió.
  for f in /pgdata/restaurar-wal/*.partial.gz; do
    [ -f "${f}" ] || continue
    [ -f "${f%.partial.gz}.gz" ] || mv "${f}" "${f%.partial.gz}.gz"
  done
  comprobar_wal "${b}"
  {
    echo "restore_command = 'test -f \"/var/lib/postgresql/data/restaurar-wal/%f.gz\" && gunzip -c \"/var/lib/postgresql/data/restaurar-wal/%f.gz\" > \"%p\"'"
    echo "recovery_target_action = 'promote'"
    [ -z "${hora}" ] || echo "recovery_target_time = '${hora}'"
  } >> /pgdata/postgresql.auto.conf
  : > /pgdata/recovery.signal
  # Como root (compose real), /pgdata es de Postgres: sin CAP_FOWNER hay que
  # tomarlo antes de cambiar sus permisos.
  [ "$(id -u)" != 0 ] || chown 0:0 /pgdata
  chmod 0700 /pgdata
  [ "$(id -u)" != 0 ] || chown -R 70:70 /pgdata
  aviso "listo: al arrancar, Postgres aplica el WAL ${hora:+hasta ${hora}}"
}

orden="${1:-}"
[ $# -eq 0 ] || shift
case "${orden}" in
  programar) programar ;;
  ciclo) ciclo ;;
  subir) subir ;;
  preparar) preparar ;;
  listar) bases ;;
  restaurar) restaurar "$@" ;;
  salud) [ $(( $(date +%s) - $(cat /tmp/ultima 2>/dev/null || echo 0) )) -lt 300 ] ;;
  *) sed -n '2,13s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
