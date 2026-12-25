#!/bin/sh
# Respaldo cifrado de Postgres y del almacén de documentos, y su restauración.
#
#   respaldo programar             respalda cada FE_RESPALDO_MINUTOS y publica /metrics
#   respaldo respaldar [--forzar]  un respaldo ahora
#   respaldo listar                respaldos completos: fecha-emisores-documentos
#   respaldo restaurar [nombre]    restaura el último (o `nombre`) en una base VACÍA
#   respaldo restaurar-objetos     repone en el almacén los objetos que falten; repetible
#   respaldo huerfanos             documentos del almacén que no están en la base
#   respaldo adelantar-contadores   nombres de archivo y números de evento (+100000)
#   respaldo vault                 trae las copias de Vault a la carpeta de trabajo
#   respaldo avanzar <rango> <n>   deja el consecutivo del rango en <n>
#
# - Primero la base y después los objetos: los objetos no cambian ni se borran,
#   así que todo lo que cita la base ya está (o el XML aún va dentro de ella).
#   El volcado solo queda como bueno (`.dump`) después de releerlo entero.
# - Todo se cifra (rclone crypt) antes de salir del contenedor. Sin
#   `respaldo_clave` no se puede abrir.
# - Los objetos solo se agregan: borrar algo en el origen no lo borra aquí.
# - En producción lleva también las copias de Vault (/vault-copias). No
#   respalda secretos (ver docs/runbook.md).
# - Ojo con `set -e`: no actúa dentro de `if`, `&&` ni `$(...)` en un `[ ]`;
#   por eso las consultas se asignan antes de compararlas.
set -eu
set -o pipefail
umask 077

leer() { tr -d '\r\n' < "$1"; }
falla() { echo "ERROR: $*" >&2; exit 1; }
aviso() { echo "$(date -u +%FT%TZ) $*"; }

: "${FE_RESPALDO_DESTINO:=/respaldos}"   # cualquier ruta de rclone
: "${FE_RESPALDO_MINUTOS:=60}"
: "${FE_RESPALDO_RECIENTES:=48}"         # los N más recientes
: "${FE_RESPALDO_DIAS:=35}"              # y el último de cada día, N días
: "${FE_RESPALDO_ESTADO:=/respaldos/.estado}"
: "${FE_RESPALDO_TRABAJO:=${FE_RESPALDO_ESTADO}}" # listas y, al restaurar, copias en claro
: "${FE_S3_BUCKET:=fe-documentos}"
: "${FE_PG_BASE:=facturacion}"

printf '*:*:*:*:%s\n' "$(leer "${FE_PG_CLAVE_ARCHIVO:?}")" > /tmp/.pgpass
export PGPASSFILE=/tmp/.pgpass PGHOST="${FE_PG_HOST:?}" PGUSER="${FE_PG_USUARIO:?}" PGDATABASE="${FE_PG_BASE}"
export PGSSLMODE="${FE_PG_SSLMODE:-verify-full}"
[ -z "${FE_PG_CA_ARCHIVO:-}" ] || export PGSSLROOTCERT="${FE_PG_CA_ARCHIVO}"
# Archivo de rclone con el destino remoto y sus credenciales (producción).
export RCLONE_CONFIG="${FE_RESPALDO_RCLONE_ARCHIVO:-}" RCLONE_LOG_LEVEL=ERROR
if [ -n "${FE_S3_CA_ARCHIVO:-}" ]; then
  # Las públicas también: el destino remoto usa un certificado de internet.
  cat /etc/ssl/certs/ca-certificates.crt "${FE_S3_CA_ARCHIVO}" > /tmp/ca.pem
  export RCLONE_CA_CERT=/tmp/ca.pem
fi
export RCLONE_CONFIG_ALMACEN_TYPE=s3 RCLONE_CONFIG_ALMACEN_PROVIDER=Minio
export RCLONE_CONFIG_ALMACEN_ENDPOINT="${FE_S3_ENDPOINT:?}"
export RCLONE_CONFIG_ALMACEN_NO_CHECK_BUCKET=true
RCLONE_CONFIG_ALMACEN_ACCESS_KEY_ID="$(leer "${FE_S3_ACCESS_KEY_ARCHIVO:?}")"
RCLONE_CONFIG_ALMACEN_SECRET_ACCESS_KEY="$(leer "${FE_S3_SECRET_KEY_ARCHIVO:?}")"
RCLONE_CONFIG_CIFRADO_PASSWORD="$(leer "${FE_RESPALDO_CLAVE_ARCHIVO:?}" | rclone obscure -)"
export RCLONE_CONFIG_ALMACEN_ACCESS_KEY_ID RCLONE_CONFIG_ALMACEN_SECRET_ACCESS_KEY RCLONE_CONFIG_CIFRADO_PASSWORD
export RCLONE_CONFIG_CIFRADO_TYPE=crypt RCLONE_CONFIG_CIFRADO_REMOTE="${FE_RESPALDO_DESTINO}"

sql() { psql -X -q -w -v ON_ERROR_STOP=1 -At "$@"; }
# Un destino que no responde es un error; una carpeta que aún no existe, no.
dumps() {
  rclone mkdir cifrado:postgres 2>/dev/null || true
  rclone lsf --files-only --include '*.dump' cifrado:postgres | sort -r
}
lineas() { wc -l < "$1" | tr -d ' '; }

# Todos los objetos que cita la base. Una columna `llave_*` nueva va aquí.
CITADOS="SELECT sha256, llave_objeto AS llave, contenido IS NOT NULL AS en_base FROM fe.artefactos
  UNION ALL SELECT sha256_xml, llave_xml, false FROM fe.eventos_radian
  UNION ALL SELECT sha256_ar, llave_ar, false FROM fe.eventos_radian WHERE llave_ar IS NOT NULL
  UNION ALL SELECT sha256_attached, llave_attached, false FROM fe.documentos_recibidos
  UNION ALL SELECT sha256_xml, llave_xml, false FROM fe.documentos_recibidos"
citados() { sql -c "SELECT llave FROM (${CITADOS}) c WHERE NOT en_base" | LC_ALL=C sort -u; }
objetos() { rclone lsf -R --files-only "$1" | LC_ALL=C sort; }

candado() {
  exec 9> /tmp/respaldo.lock
  flock -n 9 || falla "ya hay un respaldo en curso en este contenedor"
}

limpiar_respaldo() {
  rclone delete --include '*.parcial' cifrado:postgres 2>/dev/null || true
  rm -f "${FE_RESPALDO_TRABAJO}"/lista.*
}

respaldar() {
  mkdir -p "${FE_RESPALDO_ESTADO}"
  candado
  trap limpiar_respaldo EXIT
  trap 'exit 1' TERM INT
  rclone mkdir cifrado:postgres
  rclone mkdir cifrado:objetos
  limpiar_respaldo
  inicio=$(date +%s)

  # Emisores y documentos nunca se borran: si hay menos que en el último
  # respaldo, esta base es otra (vacía o restaurada) y no debe desplazarlo.
  emisores="$(sql -c 'SELECT count(*) FROM fe.emisores')"
  documentos="$(sql -c 'SELECT count(*) FROM fe.documentos')"
  previo="$(dumps | sed -n '/-[0-9][0-9]*-[0-9][0-9]*\.dump$/p' | sed -n 1p)"
  if [ -n "${previo}" ] && [ "${1:-}" != --forzar ]; then
    p="${previo%.dump}"; p_doc="${p##*-}"; p="${p%-*}"; p_emi="${p##*-}"
    if [ "${emisores}" -lt "${p_emi}" ] || [ "${documentos}" -lt "${p_doc}" ]; then
      falla "la base tiene ${emisores} emisores y ${documentos} documentos, menos que el último respaldo (${previo}). Si es correcto (base restaurada), use: respaldo respaldar --forzar"
    fi
  fi

  nombre="$(date -u +%Y%m%dT%H%M%SZ)-${emisores}-${documentos}.dump"
  parcial="cifrado:postgres/${nombre}.parcial"
  pg_dump --format=custom --schema=fe --no-password | rclone rcat "${parcial}"
  rclone cat "${parcial}" | pg_restore -f /dev/null
  # Lo citado se lista antes de copiar: ya está en el almacén.
  citados > "${FE_RESPALDO_TRABAJO}/lista.citados"
  # --immutable: un objeto con el mismo nombre y otro tamaño es un error.
  copia=bien
  rclone copy "almacen:${FE_S3_BUCKET}" cifrado:objetos --immutable --size-only --transfers 4 || copia=mal
  if [ -d /vault-copias ]; then rclone copy /vault-copias cifrado:vault --include '*.snap' || copia=mal; fi
  # El volcado ya está comprobado y se guarda siempre: un almacén caído o un
  # objeto perdido no deben dejar la base sin respaldo.
  rclone moveto "${parcial}" "cifrado:postgres/${nombre}"
  podar
  [ "${copia}" = bien ] || falla "volcado ${nombre} guardado, pero no se pudieron copiar todos los objetos"
  objetos cifrado:objetos > "${FE_RESPALDO_TRABAJO}/lista.copiados"
  LC_ALL=C comm -23 "${FE_RESPALDO_TRABAJO}/lista.citados" "${FE_RESPALDO_TRABAJO}/lista.copiados" \
    > "${FE_RESPALDO_TRABAJO}/lista.faltan"
  faltan="$(lineas "${FE_RESPALDO_TRABAJO}/lista.faltan")"
  if [ "${faltan}" -gt 0 ]; then
    aviso "FALTAN ${faltan} objeto(s) que cita la base y no están en el almacén ni en el respaldo. Los primeros:" >&2
    head -n 5 "${FE_RESPALDO_TRABAJO}/lista.faltan" >&2
  fi
  tamano="$(rclone size --json "cifrado:postgres/${nombre}" | sed -n 's/.*"bytes":\([0-9]*\).*/\1/p')"
  fin=$(date +%s)
  guardar_estado "${fin}" "$((fin - inicio))" "${tamano:-0}" "${faltan}"
  aviso "respaldo ${nombre} completo en $((fin - inicio)) s; objetos: $(lineas "${FE_RESPALDO_TRABAJO}/lista.copiados")"
}

# Conserva los más recientes y el último de cada día.
podar() {
  limite="$(date -u -d "@$(( $(date +%s) - FE_RESPALDO_DIAS * 86400 ))" +%Y%m%d)"
  dumps | awk -v n="${FE_RESPALDO_RECIENTES}" -v limite="${limite}" '
    { dia = substr($0, 1, 8); ultimo = !(dia in visto); visto[dia] = 1 }
    NR > n && !(ultimo && dia >= limite) { print }' \
  | while IFS= read -r viejo; do rclone deletefile "cifrado:postgres/${viejo}"; done
}

guardar_estado() {
  mkdir -p "${FE_RESPALDO_ESTADO}"
  echo "$1 $2 $3 $4" > "${FE_RESPALDO_ESTADO}/ultimo.tmp"
  mv "${FE_RESPALDO_ESTADO}/ultimo.tmp" "${FE_RESPALDO_ESTADO}/ultimo"
}

publicar() { # $1: fallos seguidos
  set -- "$1" $(cat "${FE_RESPALDO_ESTADO}/ultimo" 2>/dev/null || echo 0 0 0 0)
  cat > /tmp/web/.metrics <<M
# HELP fe_respaldo_ultimo_exito_segundos Hora del último respaldo completo (0: ninguno).
# TYPE fe_respaldo_ultimo_exito_segundos gauge
fe_respaldo_ultimo_exito_segundos $2
# HELP fe_respaldo_duracion_segundos Duración del último respaldo completo.
# TYPE fe_respaldo_duracion_segundos gauge
fe_respaldo_duracion_segundos $3
# HELP fe_respaldo_base_bytes Tamaño del último volcado de la base.
# TYPE fe_respaldo_base_bytes gauge
fe_respaldo_base_bytes $4
# HELP fe_respaldo_fallos_seguidos Intentos fallidos desde el último respaldo completo.
# TYPE fe_respaldo_fallos_seguidos gauge
fe_respaldo_fallos_seguidos $1
# HELP fe_respaldo_objetos_faltantes Objetos que cita la base y no están en el almacén ni en el respaldo.
# TYPE fe_respaldo_objetos_faltantes gauge
fe_respaldo_objetos_faltantes ${5:-0}
M
  if [ -d /vault-copias ]; then
    echo '# TYPE fe_respaldo_vault_segundos gauge'
    echo "fe_respaldo_vault_segundos $(ls /vault-copias | sed -n 's/^\([0-9]*\)\.snap$/\1/p' | sort -n | sed -n '$p' | sed 's/^$/0/' | awk '{ print } END { if (!NR) print 0 }')"
  fi >> /tmp/web/.metrics
  if [ -n "${FE_CERTIFICADOS_VENCE_ARCHIVO:-}" ]; then
    echo '# TYPE fe_certificados_vencen_segundos gauge'
    echo "fe_certificados_vencen_segundos $(leer "${FE_CERTIFICADOS_VENCE_ARCHIVO}")"
  fi >> /tmp/web/.metrics
  mv /tmp/web/.metrics /tmp/web/metrics
}

programar() {
  mkdir -p /tmp/web "${FE_RESPALDO_ESTADO}"
  fallos=0
  publicar 0
  env -i PATH="${PATH}" RCLONE_CONFIG="" rclone serve http /tmp/web --addr 0.0.0.0:9466 --read-only --dir-cache-time 1s &
  web=$!
  trap 'kill "${web}" 2>/dev/null; exit 0' TERM INT
  proximo=0
  while :; do
    ultimo="$(cut -d' ' -f1 "${FE_RESPALDO_ESTADO}/ultimo" 2>/dev/null || echo 0)"
    ahora=$(date +%s)
    if [ "${ahora}" -ge $(( ultimo + FE_RESPALDO_MINUTOS * 60 )) ] && [ "${ahora}" -ge "${proximo}" ]; then
      # Proceso aparte: `set -e` no actúa dentro de una condición.
      if "$0" respaldar; then
        fallos=0
      else
        fallos=$((fallos + 1)); proximo=$(( $(date +%s) + 900 ))
        aviso "respaldo fallido (${fallos} seguidos); reintento en 15 min" >&2
      fi
    fi
    publicar "${fallos}"
    sleep 60 & wait $!
  done
}

huerfanos() {
  t="${FE_RESPALDO_TRABAJO}"
  sql -c "SELECT llave FROM (${CITADOS}) c" | LC_ALL=C sort -u > "${t}/lista.base"
  objetos "almacen:${FE_S3_BUCKET}" > "${t}/lista.almacen"
  LC_ALL=C comm -13 "${t}/lista.base" "${t}/lista.almacen" > "${t}/lista.huerfanos"
  aviso "objetos del almacén que no están en la base: $(lineas "${t}/lista.huerfanos")"
  # sed y no grep: sin coincidencias no es un error.
  sed -n '/\/xml-firmado\.xml$/p' "${t}/lista.huerfanos" | while IFS= read -r llave; do
    numero="$(rclone cat "almacen:${FE_S3_BUCKET}/${llave}" | tr -d '\n' \
      | sed -n 's|.*</cbc:ProfileExecutionID>[[:space:]]*<cbc:ID[^>]*>\([^<]*\)</cbc:ID>.*|\1|p')"
    printf 'emitido-sin-registro\t%s\t%s\n' "${numero:-?}" "${llave}"
  done
  sed -n '/\/evento-[0-9]*\.xml$/s/^/evento-sin-registro\t/p; /\/factura\.xml$/s/^/recibido-sin-registro\t/p' "${t}/lista.huerfanos"
}

limpiar_trabajo() { rm -rf "${FE_RESPALDO_TRABAJO}"/objetos.* "${FE_RESPALDO_TRABAJO}"/lista.* "${FE_RESPALDO_TRABAJO}/base.sql"; }
preparar_trabajo() {
  candado
  limpiar_trabajo
  trap limpiar_trabajo EXIT
  trap 'exit 1' TERM INT
}

# Repone lo que falta en el almacén. Un objeto dañado en el respaldo no impide
# subir los demás; falla al final si queda algo citado sin reponer.
restaurar_objetos() {
  t="${FE_RESPALDO_TRABAJO}"
  copia="$(mktemp -d "${t}/objetos.XXXXXX")"
  objetos cifrado:objetos > "${t}/lista.respaldo"
  objetos "almacen:${FE_S3_BUCKET}" > "${t}/lista.almacen"
  LC_ALL=C comm -23 "${t}/lista.respaldo" "${t}/lista.almacen" > "${t}/lista.reponer"
  if [ -s "${t}/lista.reponer" ]; then
    rclone copy cifrado:objetos "${copia}" --files-from-raw "${t}/lista.reponer" --transfers 4 \
      || aviso "algunos objetos del respaldo no se pudieron leer" >&2
    sql -F ' ' -c "SELECT encode(sha256, 'hex'), llave FROM (${CITADOS}) c" > "${t}/lista.sumas"
    (cd "${copia}" && find . -type f -exec sha256sum {} +) | sed 's|  \./| |' > "${t}/lista.leidos"
    awk 'NR == FNR { suma[$2] = $1; next } ($2 in suma) && suma[$2] != $1 { print $2 }' \
      "${t}/lista.sumas" "${t}/lista.leidos" > "${t}/lista.danados"
    while IFS= read -r llave; do
      echo "objeto-dañado	${llave}"
      rm -f "${copia:?}/${llave}"
    done < "${t}/lista.danados"
    rclone copy "${copia}" "almacen:${FE_S3_BUCKET}" --immutable --size-only --transfers 4
  fi
  objetos "almacen:${FE_S3_BUCKET}" > "${t}/lista.almacen"
  citados > "${t}/lista.citados"
  LC_ALL=C comm -23 "${t}/lista.citados" "${t}/lista.almacen" > "${t}/lista.faltan"
  sed 's/^/objeto-faltante\t/' "${t}/lista.faltan"
  aviso "objetos por reponer: $(lineas "${t}/lista.reponer"); citados por la base que siguen faltando: $(lineas "${t}/lista.faltan")"
}
exigir_objetos() {
  [ ! -s "${FE_RESPALDO_TRABAJO}/lista.faltan" ] || falla "faltan objetos; la base quedó restaurada. Se puede repetir: respaldo restaurar-objetos"
}

# Nombres de archivo y números de evento: con margen, también los que aún no
# existían en la base restaurada.
contadores() {
  cat <<'S'
UPDATE fe.consecutivos_archivo SET ultimo = ultimo + 100000;
INSERT INTO fe.consecutivos_archivo (emisor_id, tipo, anio, ultimo)
SELECT e.id, t, extract(year FROM now() AT TIME ZONE 'America/Bogota'), 100000
  FROM fe.emisores e, unnest(ARRAY['fv', 'nc', 'nd', 'ar', 'ad', 'z']) t ON CONFLICT DO NOTHING;
UPDATE fe.consecutivos_evento SET ultimo = ultimo + 100000;
INSERT INTO fe.consecutivos_evento (emisor_id, ultimo) SELECT id, 100000 FROM fe.emisores ON CONFLICT DO NOTHING;
S
}

# Las copias de Vault del respaldo, en FE_RESPALDO_TRABAJO/vault.
vault_copias() {
  rclone copy cifrado:vault "${FE_RESPALDO_TRABAJO}/vault"
  ls -l "${FE_RESPALDO_TRABAJO}/vault"
}

restaurar() {
  nombre="${1:-}"
  [ -n "${nombre}" ] || nombre="$(dumps | sed -n 1p)"
  [ -n "${nombre}" ] || falla "no hay respaldos en ${FE_RESPALDO_DESTINO}"
  roles="$(sql -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('fe_migrador', 'fe_api', 'fe_worker')")"
  [ "${roles}" = 3 ] || falla "faltan roles: ejecute antes fe-api --migrar"
  existe="$(sql -c "SELECT to_regclass('fe.emisores') IS NOT NULL")"
  case "${existe}" in
    f) ;;
    t) filas="$(sql -c 'SELECT (SELECT count(*) FROM fe.emisores) + (SELECT count(*) FROM fe.documentos)')"
       [ "${filas}" = 0 ] || falla "la base ya tiene datos: solo se restaura en una base vacía" ;;
    *) falla "no se pudo comprobar si la base está vacía" ;;
  esac
  aviso "restaurando ${nombre}"
  # Primero completo a un archivo: un volcado cortado no debe llegar a la base.
  rclone cat "cifrado:postgres/${nombre}" | pg_restore -f "${FE_RESPALDO_TRABAJO}/base.sql"
  {
    echo 'SET client_min_messages = warning;'
    echo 'DROP SCHEMA IF EXISTS fe CASCADE;'
    cat "${FE_RESPALDO_TRABAJO}/base.sql"
    # Nombres de archivo y números de evento usados después del respaldo: no
    # deben repetirse ante la DIAN y los huecos no importan.
    contadores
  } > "${FE_RESPALDO_TRABAJO}/lista.sql"
  sql --single-transaction -o /dev/null -f "${FE_RESPALDO_TRABAJO}/lista.sql"
  rm -f "${FE_RESPALDO_TRABAJO}/base.sql" "${FE_RESPALDO_TRABAJO}/lista.sql"
  documentos="$(sql -c 'SELECT count(*) FROM fe.documentos')"
  aviso "base restaurada: ${documentos} documentos"
  # Primero reponer: el respaldo puede tener XML posteriores al volcado.
  restaurar_objetos
  huerfanos
  exigir_objetos
  aviso "restauración terminada. Siga con docs/runbook.md: migrar, consecutivos y contingencia antes de emitir"
}

avanzar() {
  case "${2:-}" in ''|*[!0-9]*) falla "uso: respaldo avanzar <id del rango> <siguiente número>" ;; esac
  # De a uno, como exige el trigger de la base (nunca hacia atrás).
  sql -v rango="$1" -v n="$2" <<'S'
SELECT set_config('fe.rango', :'rango', false), set_config('fe.n', :'n', false) \g /dev/null
DO $$
DECLARE r uuid := current_setting('fe.rango'); n bigint := current_setting('fe.n'); s bigint;
        inicial bigint; t timestamptz := date_trunc('second', now());
BEGIN
  SELECT siguiente INTO s FROM fe.rangos_numeracion WHERE id = r FOR UPDATE;
  IF s IS NULL THEN RAISE EXCEPTION 'no existe el rango %', r; END IF;
  IF n < s THEN RAISE EXCEPTION 'el rango ya va en %, no se retrocede', s; END IF;
  inicial := s;
  WHILE s < n LOOP
    s := s + 1;
    UPDATE fe.rangos_numeracion SET siguiente = s WHERE id = r;
  END LOOP;
  -- Queda en la auditoría encadenada (formato de fe_store::auditoria).
  INSERT INTO fe.auditoria (emisor_id, ocurrido_en, tipo, entidad_id, evento)
  SELECT emisor_id, t, 'rango.avanzado', r,
         format('{"datos":{"desde":"%s","hasta":"%s"},"emisor_id":"%s","entidad_id":"%s","ocurrido_en":"%s","tipo":"rango.avanzado"}',
                inicial, n, emisor_id, r, to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
    FROM fe.rangos_numeracion WHERE id = r;
END $$;
SELECT 'siguiente número: ' || prefijo || siguiente FROM fe.rangos_numeracion WHERE id = :'rango';
S
}

orden="${1:-programar}"
[ $# -eq 0 ] || shift
case "${orden}" in
  programar) programar ;;
  respaldar) respaldar "$@" ;;
  listar) dumps ;;
  restaurar) preparar_trabajo; restaurar "$@" ;;
  restaurar-objetos) preparar_trabajo; restaurar_objetos; exigir_objetos ;;
  huerfanos) preparar_trabajo; huerfanos ;;
  adelantar-contadores) contadores | sql --single-transaction; aviso "contadores adelantados" ;;
  vault) vault_copias ;;
  avanzar) avanzar "$@" ;;
  *) falla "orden desconocida: ${orden}" ;;
esac
