#!/usr/bin/env bash
# Prueba de carga de la API con k6 (paso opcional `carga` de
# scripts/ci-local.sh; no corre en el CI por defecto).
#
#   deploy/carga/carga.sh                      # 200 req/s durante 3 min
#   FE_CARGA_RPS=300 FE_CARGA_DURACION=2m deploy/carga/carga.sh
#   deploy/carga/carga.sh --sin-build          # reutiliza las imágenes fe-carga/*:carga
#
# Qué hace:
# 1. Compila fe-api y fe-worker con FEATURES=carga (imágenes
#    fe-carga/fe-api:carga y fe-carga/fe-worker:carga; nunca a producción).
# 2. Genera secretos ALEATORIOS y ficticios en un directorio temporal (PIN,
#    clave técnica, contraseñas, token) que se borra al terminar.
# 3. Levanta el proyecto aislado `fe-carga` (docker-compose.carga.yml): red
#    interna sin salida, sin puertos publicados y sin volúmenes (tmpfs).
# 4. Corre k6 (emitir.js) y guarda en resultados-k6/<fecha>/ el resumen, la
#    salida y /metrics de fe-api (incluye fe_api_emision_bloqueo_segundos) y
#    de fe-worker.
# 5. Guarda los logs de fe-api y fe-worker y baja el proyecto (`down`, sin
#    -v: no hay volúmenes que borrar).
#
# Sale con el código de k6: distinto de 0 si no se cumplen los umbrales
# (p99 < 30 ms, errores < 0,1 %, sin iteraciones descartadas).
#
# FE_CARGA_CPUSET=0-2 confina TODO el proyecto a esos núcleos (menos calor;
# los resultados no son comparables con una corrida sin confinar).
set -euo pipefail

aqui="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
raiz="$(cd "${aqui}/../.." && pwd)"
compose=(docker compose -p fe-carga -f "${aqui}/docker-compose.carga.yml")
construir=1
[[ "${1:-}" == "--sin-build" ]] && construir=0

aleatorio() { od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'; }

secretos="$(mktemp -d "${TMPDIR:-/tmp}/fe-carga-secretos.XXXXXX")"
fecha="$(date +%Y%m%d-%H%M%S)"
resultados="${raiz}/resultados-k6/${fecha}"
mkdir -p "${resultados}"
limpiar() {
  if [[ -n "${muestreo:-}" ]]; then kill "${muestreo}" 2>/dev/null || true; fi
  # Logs de la API y el worker (sin PII ni XML por diseño: CUFE, NIT,
  # estado y código de error).
  "${compose[@]}" logs --no-color > "${resultados}/logs.txt" 2>&1 || true
  "${compose[@]}" --profile k6 down --remove-orphans >/dev/null 2>&1 || true
  # Solo el directorio temporal creado arriba (mktemp con prefijo fijo).
  case "${secretos}" in
    */fe-carga-secretos.??????) [[ -d "${secretos}" ]] && rm -rf -- "${secretos}" ;;
  esac
}
trap limpiar EXIT

export FE_CARGA_SECRETOS="${secretos}"
export FE_CARGA_RESULTADOS="${resultados}"
FE_CARGA_UID="$(id -u)"
FE_CARGA_GID="$(id -g)"
export FE_CARGA_UID FE_CARGA_GID

# Secretos ficticios de un solo uso.
umask 022
escribir() { printf '%s' "$2" > "${secretos}/$1.txt"; }
escribir postgres_password "$(aleatorio 24)"
escribir postgres_migrador_password "$(aleatorio 24)"
escribir postgres_api_password "$(aleatorio 24)"
escribir postgres_worker_password "$(aleatorio 24)"
escribir minio_root_user "fe-carga-$(aleatorio 4)"
escribir minio_root_password "$(aleatorio 24)"
escribir minio_app_user "fe-app"
escribir minio_app_password "$(aleatorio 24)"
escribir fe_pii_clave "$(aleatorio 32)"
# FE_CARGA_EMISORES (4): la meta de 200 req/s es el total de la API,
# repartido entre emisores (cada uno con su rango y su cabeza de
# auditoría; un emisor serializa sus emisiones). FE_CARGA_EMISORES=1 mide el
# techo de un solo emisor. Solo el primero coincide con el simulador del
# worker (los demás se rechazan allí; la meta es la de la API).
dv() {
  local n="$1" pesos=(3 7 13 17 19 23 29 37 41 43 47 53 59 67 71) s=0 i
  for (( i = 0; i < ${#n}; i++ )); do
    s=$(( s + ${n:${#n}-1-i:1} * pesos[i] ))
  done
  s=$(( s % 11 ))
  if (( s > 1 )); then echo $(( 11 - s )); else echo "${s}"; fi
}
emisores="${FE_CARGA_EMISORES:-4}"
: > "${secretos}/fe_api_token.txt"
: > "${secretos}/fe_api_claves.txt"
: > "${secretos}/sembrar-extra.sql"
for (( i = 0; i < emisores; i++ )); do
  nit=$(( 900000001 + i ))
  token="fe_carga_$(aleatorio 24)"
  printf '%s\n' "${token}" >> "${secretos}/fe_api_token.txt"
  printf 'erp-carga-%d %s %s\n' "${i}" "${nit}" "$(printf '%s' "${token}" | sha256sum | cut -d' ' -f1)" >> "${secretos}/fe_api_claves.txt"
  if (( i > 0 )); then
    cat >> "${secretos}/sembrar-extra.sql" <<SQL
INSERT INTO fe.emisores (id, nit, datos, ambiente, secretos_ref)
SELECT gen_random_uuid(), '${nit}', jsonb_set(jsonb_set(datos, '{identificacion,numero}', '"${nit}"'), '{identificacion,dv}', '$(dv "${nit}")'), 2, secretos_ref
  FROM fe.emisores WHERE nit = '900000001';
INSERT INTO fe.rangos_numeracion (id, emisor_id, clase, prefijo, resolucion, desde, hasta,
    siguiente, vigencia_desde, vigencia_hasta, clave_tecnica_ref, contingencia)
SELECT gen_random_uuid(), e.id, 'factura', 'SETP', '18760000001', 990000000, 995000000, 990000000,
       current_date - 365, current_date + 365, 'rango-carga', false
  FROM fe.emisores e WHERE e.nit = '${nit}';
SQL
  fi
done
unset token
mkdir -p "${secretos}/fe-secretos/software-carga" "${secretos}/fe-secretos/rango-carga"
printf '%s' "00000000-0000-4000-8000-$(aleatorio 6)" > "${secretos}/fe-secretos/software-carga/software_id.txt"
printf '%s' "$(( 10000 + 0x$(aleatorio 2) ))" > "${secretos}/fe-secretos/software-carga/pin.txt"
printf '%s' "carga-$(aleatorio 16)" > "${secretos}/fe-secretos/rango-carga/clave_tecnica.txt"
chmod 0755 "${secretos}"
chmod 0644 "${secretos}"/*.txt
# Secretos del software y del rango: como exige fe-dian (archivo 0600 en
# un directorio 0700); fe-api y fe-worker corren con el UID del host.
find "${secretos}/fe-secretos" -type d -exec chmod 0700 {} +
find "${secretos}/fe-secretos" -type f -exec chmod 0600 {} +
# Parte pública de la PKI de prueba de fe-api (la escribe la API al arrancar).
mkdir -p "${secretos}/ancla"
chmod 0755 "${secretos}/ancla"

if [[ ${construir} -eq 1 ]]; then
  for bin in fe-api fe-worker; do
    echo "==> imagen fe-carga/${bin}:carga (FEATURES=carga)"
    docker build -q --build-arg BIN="${bin}" --build-arg FEATURES=carga \
      --build-arg JOBS="${FE_BUILD_JOBS:-${FE_CI_CPUS:-$(( ($(nproc) + 1) / 2 ))}}" \
      -t "fe-carga/${bin}:carga" "${raiz}" >/dev/null
  done
fi

echo "==> levantando el proyecto fe-carga"
servicios=(fe-api fe-worker)
# FE_CARGA_SIN_WORKER=1: solo la API (aísla la emisión de la competencia del
# worker por la cabeza de la auditoría del emisor, la CPU y la base).
[[ "${FE_CARGA_SIN_WORKER:-0}" == "1" ]] && servicios=(fe-api)
"${compose[@]}" up -d --wait "${servicios[@]}"

# Muestreo cada 5 s (diagnóstico de la cola del p99): CPU/memoria de los
# contenedores y, de la base, backlog del outbox, XML pendientes de subir,
# tamaño de la base y del WAL y checkpoints. Sin datos de documentos.
psql_carga() {
  "${compose[@]}" exec -T postgres psql -X -q -U facturacion -d facturacion -Atc "$1"
}
SQL_MUESTRA="SELECT to_char(now(), 'HH24:MI:SS'),
  (SELECT count(*) FROM fe.outbox WHERE completado_en IS NULL AND fallido_en IS NULL),
  (SELECT count(*) FROM fe.artefactos WHERE subido_en IS NULL),
  pg_database_size(current_database()) / 1048576,
  (SELECT sum(size) / 1048576 FROM pg_ls_waldir()),
  (SELECT num_timed || '/' || num_requested FROM pg_stat_checkpointer),
  (SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'autovacuum worker')"
muestrear() {
  echo "hora outbox_pendiente xml_sin_subir bd_mb wal_mb checkpoints(t/r) autovacuum" > "${resultados}/muestras-bd.txt"
  while sleep 5; do
    psql_carga "${SQL_MUESTRA}" 2>/dev/null | tr '|' ' ' >> "${resultados}/muestras-bd.txt" || true
    { date +%H:%M:%S
      docker stats --no-stream --format '  {{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' \
        $("${compose[@]}" ps -q) 2>/dev/null || true; } >> "${resultados}/stats.txt"
  done
}
muestrear &
muestreo=$!

rps="${FE_CARGA_RPS:-200}"
echo "==> k6: ${rps} req/s durante ${FE_CARGA_DURACION:-3m} con ${emisores} emisor(es) (resultados en resultados-k6/${fecha})"
rc=0
"${compose[@]}" run --rm --no-deps \
  -e FE_CARGA_RPS="${rps}" \
  -e FE_CARGA_DURACION="${FE_CARGA_DURACION:-3m}" \
  -e FE_CARGA_CALENTAMIENTO="${FE_CARGA_CALENTAMIENTO:-20s}" \
  -e FE_CARGA_LINEAS="${FE_CARGA_LINEAS:-1}" \
  -e FE_CARGA_CORRIDA="${fecha}" \
  k6 run --quiet --summary-export /resultados/resumen.json /carga/emitir.js \
  2>&1 | tee "${resultados}/k6.txt" || rc=$?
"${compose[@]}" run --rm --no-deps metricas >/dev/null 2>&1 || echo "no se pudieron leer las métricas" >&2

# Drenaje: con el worker, cuánto tarda en vaciarse el backlog del outbox y
# de las subidas después de la carga (FE_CARGA_DRENAJE_MAX segundos, 900).
if [[ "${FE_CARGA_SIN_WORKER:-0}" != "1" ]]; then
  inicio=$(date +%s)
  max="${FE_CARGA_DRENAJE_MAX:-900}"
  while :; do
    fila="$(psql_carga "SELECT (SELECT count(*) FROM fe.outbox WHERE completado_en IS NULL AND fallido_en IS NULL AND disponible_en <= now()),
                               (SELECT count(*) FROM fe.artefactos WHERE subido_en IS NULL)" 2>/dev/null || echo "?|?")"
    t=$(( $(date +%s) - inicio ))
    if [[ "${fila}" == "0|0" ]]; then
      echo "==> backlog vacío ${t} s después de la carga" | tee "${resultados}/drenaje.txt"
      break
    fi
    if (( t >= max )); then
      echo "==> backlog sin vaciar tras ${t} s (outbox|xml sin subir: ${fila})" | tee "${resultados}/drenaje.txt"
      break
    fi
    sleep 5
  done
  "${compose[@]}" run --rm --no-deps metricas >/dev/null 2>&1 || true
fi
kill "${muestreo}" 2>/dev/null || true
psql_carga "SELECT relname, n_live_tup, n_dead_tup, autovacuum_count, autoanalyze_count
              FROM pg_stat_user_tables WHERE schemaname = 'fe' ORDER BY n_dead_tup DESC LIMIT 8" \
  > "${resultados}/tablas.txt" 2>/dev/null || true

# Resumen del tiempo con el rango bloqueado (histograma de fe-api).
if [[ -s "${resultados}/metricas-api.txt" ]]; then
  echo "==> fe_api_emision_bloqueo_segundos (factura)"
  grep '^fe_api_emision_bloqueo_segundos.*clase="factura"' "${resultados}/metricas-api.txt" \
    | sed 's/^fe_api_emision_bloqueo_segundos//' | tee "${resultados}/bloqueo.txt" || true
fi
echo "==> k6 terminó con código ${rc}"
exit "${rc}"
