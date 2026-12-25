#!/usr/bin/env bash
# CI local: mismos pasos que .github/workflows/ci.yml, todo dentro de
# contenedores (el host no necesita Rust).
#
#   scripts/ci-local.sh            # todos los pasos
#   scripts/ci-local.sh fmt clippy # solo algunos pasos
#
# Pasos: fmt clippy test postgres xsd firma pdf test-set-simulado audit deny catalogos gitleaks compose trivy sbom
#
# Pasos opcionales (no entran por defecto: son ruidosos o largos):
#   scripts/ci-local.sh bench           # metas de criterion (p99 de muestras individuales)
#   scripts/ci-local.sh bench --check   # además falla si p99 > meta x (1 - margen); margen
#                                       # FE_BENCH_MARGEN (por ciento, 20 por defecto; ver benches/metas.rs)
#   scripts/ci-local.sh restauracion    # respaldo y restauración en un stack aislado
#   scripts/ci-local.sh wal             # archivo de WAL y vuelta a una hora exacta (~2 min)
#   scripts/ci-local.sh entrada         # certificado de Let's Encrypt contra su servidor de pruebas
#   scripts/ci-local.sh produccion      # stack de producción de punta a punta, con Vault y TLS
#   scripts/ci-local.sh carga           # k6 a 200 solicitudes/s contra un stack aislado
#                                       # (deploy/carga/carga.sh); resultados en resultados-k6/
#
# - Registro de cargo y target/ en volúmenes con nombre. target se monta en
#   /target (fuera del proyecto) para que Docker no cree ./target como root.
# - Corre como el usuario del host para no dejar archivos de root.
# - Solo contenedores temporales (--rm); no borra imágenes ni volúmenes.
set -euo pipefail

raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${raiz}"

# Imágenes fijadas por tag y digest (mantener alineadas con ci.yml y Dockerfile).
RUST_IMAGE="${RUST_IMAGE:-rust:1.100.1-alpine3.25@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0}"
GITLEAKS_IMAGE="${GITLEAKS_IMAGE:-zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f}"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
TOOLS_IMAGE="${TOOLS_IMAGE:-fe-ci-tools:1.100.1}"
# xmllint (libxml2 2.13.9), xmlsec1 1.3.11, poppler-utils 25.12.0, zbar
# 0.23.93 e imagemagick 7.1.2.38 sobre alpine 3.25.1 fijado por digest; ver deploy/ci/xml.Dockerfile.
# El tag cambia con cada paquete para que una imagen vieja no se reutilice.
XML_IMAGE="${XML_IMAGE:-fe-xml-tools:2.13.9-xmlsec1.3.11-poppler25.12.0-zbar0.23.93-im7.1.2.38-bb1.38.0r13}"
# Imágenes que analiza Trivy (FE_IMAGENES_APP="img1 img2" para otras, p. ej.
# las de un smoke en un proyecto aislado).
read -r -a IMAGENES_APP <<< "${FE_IMAGENES_APP:-facturacion/fe-api:dev facturacion/fe-worker:dev facturacion/fe-respaldo:dev facturacion/fe-wal:dev facturacion/fe-entrada:dev}"
# Postgres efímero del paso `postgres` (misma versión que docker-compose.yml).
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:17.12-alpine3.25}"
VOL_CARGO="facturacion-cargo-home"
VOL_TARGET="facturacion-target"
# Base de datos de Trivy: por defecto en tmpfs (se descarga en cada corrida;
# el disco del host de desarrollo va justo). TRIVY_CACHE_VOLUMEN=1 la guarda
# en este volumen con nombre.
VOL_TRIVY="facturacion-trivy-cache"
UID_GID="$(id -u):$(id -g)"
# Tope de CPU de los contenedores que compilan y prueban (--cpus) y de los
# trabajos de cargo: la mitad de los núcleos por defecto, para no calentar ni
# acaparar el equipo. FE_CI_CPUS=6 scripts/ci-local.sh usa 6.
FE_CI_CPUS="${FE_CI_CPUS:-$(( ($(nproc) + 1) / 2 ))}"
if ! [[ "${FE_CI_CPUS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "FE_CI_CPUS debe ser un entero mayor que 0" >&2
  exit 2
fi
# docker run --cpus rechaza más núcleos de los que hay.
if (( FE_CI_CPUS > $(nproc) )); then FE_CI_CPUS="$(nproc)"; fi
export FE_CI_CPUS
LIMITES=(--cpus "${FE_CI_CPUS}" -e "CARGO_BUILD_JOBS=${FE_CI_CPUS}")

pasos=()
BENCH_CHECK=0
for a in "$@"; do
  if [[ "${a}" == "--check" ]]; then BENCH_CHECK=1; else pasos+=("${a}"); fi
done
[[ ${#pasos[@]} -eq 0 ]] && pasos=(fmt clippy test postgres xsd firma pdf test-set-simulado audit deny catalogos gitleaks compose trivy sbom)

titulo() { printf '\n==> %s\n' "$*"; }

asegurar_volumen() {
  docker volume inspect "$1" >/dev/null 2>&1 || docker volume create "$1" >/dev/null
  # Los volúmenes nuevos pertenecen a root: se entregan al usuario del host.
  docker run --rm --user 0:0 -v "$1:/v" --entrypoint /bin/sh "${RUST_IMAGE}" -c "chown ${UID_GID} /v"
}

preparar_cargo() {
  if ! docker image inspect "${TOOLS_IMAGE}" >/dev/null 2>&1; then
    titulo "construyendo imagen de herramientas ${TOOLS_IMAGE}"
    docker build --build-arg "RUST_IMAGE=${RUST_IMAGE}" -t "${TOOLS_IMAGE}" -f deploy/ci/Dockerfile deploy/ci
  fi
  asegurar_volumen "${VOL_CARGO}"
  asegurar_volumen "${VOL_TARGET}"
}

cargo_en_contenedor() {
  local extra=()
  [[ -n "${RUSTFLAGS_CI:-}" ]] && extra=(-e "RUSTFLAGS=${RUSTFLAGS_CI}")
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 "${extra[@]}" \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -w /work "${TOOLS_IMAGE}" "$@"
}

cargo_test() {
  # Igual que el CI: advertencias del compilador como errores.
  RUSTFLAGS_CI="-D warnings" cargo_en_contenedor cargo test --workspace --all-features --locked
}

# FE_PG_PAQUETES: paquetes a probar (por defecto "-p fe-store -p fe-api -p fe-worker").
postgres_integracion() {
  # Pruebas de integración de fe-store, fe-api y fe-worker (punta a punta con
  # el simulador DIAN y un SMTP de prueba en proceso) contra un Postgres real y
  # efímero: contenedor --rm con datos en tmpfs, en una red propia (Postgres
  # no publica puertos al host), contraseña aleatoria de un solo uso en un
  # archivo temporal.
  # `max_wal_size`: el valor por defecto (1 GB) llenaba el tmpfs, porque cada
  # prueba crea su propia base.
  # Al terminar se borran el contenedor, la red y el archivo (solo esos).
  local sufijo red pg tmp i rc=0
  sufijo="$$-$(date +%s)"
  red="fe-ci-pg-red-${sufijo}"
  pg="fe-ci-pg-${sufijo}"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "docker stop '${pg}' >/dev/null 2>&1 || true; docker network rm '${red}' >/dev/null 2>&1 || true; rm -rf '${tmp}'" RETURN
  od -An -tx1 -N 24 /dev/urandom | tr -d ' \n' > "${tmp}/clave"
  chmod 0644 "${tmp}/clave"
  docker network create "${red}" >/dev/null || return 1
  docker run -d --rm --name "${pg}" --network "${red}" \
    --user 70:70 --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /var/lib/postgresql/data:size=1g,uid=70,gid=70,mode=0700 \
    --tmpfs /var/run/postgresql:size=1m,uid=70,gid=70 \
    -v "${tmp}/clave:/run/clave:ro" -e POSTGRES_PASSWORD_FILE=/run/clave \
    -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
    "${POSTGRES_IMAGE}" -c max_connections=300 -c fsync=off \
    -c max_wal_size=128MB -c min_wal_size=32MB >/dev/null || return 1
  for i in $(seq 1 60); do
    docker exec "${pg}" pg_isready -q -h 127.0.0.1 -U postgres && break
    sleep 1
  done
  docker exec "${pg}" pg_isready -q -h 127.0.0.1 -U postgres || { echo "Postgres no arrancó" >&2; return 1; }
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" --network "${red}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e RUSTFLAGS="-D warnings" \
    -e FE_PG_PRUEBAS_HOST="${pg}" -e FE_PG_PRUEBAS_USUARIO=postgres \
    -e FE_PG_PRUEBAS_CLAVE_ARCHIVO=/run/pg_clave -e FE_PG_PRUEBAS_EXIGIR=1 \
    -v "${tmp}/clave:/run/pg_clave:ro" \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -w /work "${TOOLS_IMAGE}" \
    cargo test ${FE_PG_PAQUETES:--p fe-store -p fe-api -p fe-worker} --all-features --locked || rc=1
  return "${rc}"
}

preparar_xml() {
  if ! docker image inspect "${XML_IMAGE}" >/dev/null 2>&1; then
    titulo "construyendo imagen ${XML_IMAGE}"
    docker build -t "${XML_IMAGE}" -f deploy/ci/xml.Dockerfile deploy/ci
  fi
}

firma_muestras() {
  # 1) Las pruebas de fe-ubl firman la muestra (factura, contingencia, NC,
  #    ND) con una PKI de prueba generada en memoria y escriben los XML
  #    firmados (también los eventos RADIAN 030-034), los casos negativos y solo la parte pública de la PKI
  #    (certificados de la raíz y la subordinada, CRL); las llaves no tocan
  #    disco. 2) xmlsec1 --verify y xmllint (XSD) sin red
  #    (scripts/verificar-firma.sh).
  local tmp
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  preparar_xml
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e FE_FIRMA_SALIDA=/salida \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -v "${tmp}:/salida" \
    -w /work "${TOOLS_IMAGE}" \
    sh -c 'cargo test -p fe-ubl --test firma --locked &&
      cargo test -p fe-crypto --features pruebas --test firma --locked -- firma_documento_no_canonico' || return 1
  docker run --rm --network none \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -v "${raiz}:/repo:ro" -v "${tmp}:/salida:ro" \
    --entrypoint /bin/sh "${XML_IMAGE}" /repo/scripts/verificar-firma.sh /salida
}

pdf_muestras() {
  # 1) Las pruebas de fe-pdf generan la representación gráfica de los XML
  #    de ejemplo de la DIAN (y una de varias páginas) con el QR, el
  #    contenido esperado del QR y los textos mínimos. 2) Herramientas
  #    externas sin red: pdftotext encuentra los textos y zbarimg lee el QR
  #    de CADA página (scripts/verificar-pdf.sh).
  local tmp
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  preparar_xml
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e FE_PDF_SALIDA=/salida \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -v "${tmp}:/salida" \
    -w /work "${TOOLS_IMAGE}" \
    cargo test -p fe-pdf --features pruebas --test representacion --locked || return 1
  docker run --rm --network none \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -v "${raiz}:/repo:ro" -v "${tmp}:/salida:ro" \
    --entrypoint /bin/sh "${XML_IMAGE}" /repo/scripts/verificar-pdf.sh /salida
}

xsd_muestras() {
  # 1) Las pruebas de fe-ubl escriben la muestra de XML en un directorio
  #    temporal; 2) xmllint --nonet la valida contra los XSD de la caja
  #    (scripts/validar-xsd.sh documenta qué se valida y qué no).
  local tmp
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  preparar_xml
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e FE_UBL_XML_SALIDA=/salida \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -v "${tmp}:/salida" \
    -w /work "${TOOLS_IMAGE}" \
    cargo test -p fe-ubl --test generacion --test evento --locked -- muestra_ida_y_vuelta eventos_generados || return 1
  docker run --rm --network none \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -v "${raiz}:/repo:ro" -v "${tmp}:/salida:ro" \
    --entrypoint /bin/sh "${XML_IMAGE}" /repo/scripts/validar-xsd.sh /salida
}

test_set_simulado() {
  # 1) Compila fe-cli con el simulador (feature `simulado`; binario musl de
  #    la imagen alpine). 2) `fe-cli --simulado test-set` sin red (el
  #    simulador escucha en 127.0.0.1 dentro del contenedor) y con el
  #    checklist completo, incluido xmllint contra los XSD de la caja.
  #    La PKI y los secretos son ficticios y viven en memoria.
  local tmp
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  preparar_xml
  cargo_en_contenedor cargo build -p fe-cli --features simulado --locked || return 1
  docker run --rm --network none \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -v "${raiz}:/repo:ro" -v "${VOL_TARGET}:/target:ro" -v "${tmp}:/salida" \
    --entrypoint /target/debug/fe-cli "${XML_IMAGE}" \
    --simulado test-set --xsd-raiz /repo --salida /salida/set
}

bench_metas() {
  # Metas de la sección Rendimiento: generar XML + CUFE (50 líneas, p99 < 5 ms)
  # y firma XAdES local (p99 < 10 ms), como percentiles de muestras
  # individuales (crates/fe-ubl/benches/metas.rs). Perfil bench = release
  # (lto fat). Con --check, FE_BENCH_CHECK=1 hace fallar el paso si el p99
  # supera meta x (1 - FE_BENCH_MARGEN/100).
  docker run --rm --init "${LIMITES[@]}" \
    --user "${UID_GID}" \
    --security-opt no-new-privileges:true \
    -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=always -e CARGO_INCREMENTAL=0 \
    -e FE_BENCH_CHECK="${BENCH_CHECK}" -e FE_BENCH_MARGEN="${FE_BENCH_MARGEN:-20}" \
    -v "${raiz}:/work" -v "${VOL_CARGO}:/cargo" -v "${VOL_TARGET}:/target" \
    -w /work "${TOOLS_IMAGE}" \
    cargo bench -p fe-ubl --bench metas --locked
}

carga_k6() {
  # Prueba de carga (deploy/carga/carga.sh): stack aislado `fe-carga` con la
  # API en modo `carga` (PKI de prueba) y el worker contra el simulador DIAN.
  "${raiz}/deploy/carga/carga.sh"
}

gitleaks_dir() {
  # Escaneo de directorio: usa la config local que además ignora secrets/ y
  # target/ (ignorados por git). El CI escanea la historia git con
  # .gitleaks.toml, sin esa excepción.
  docker run --rm --user "${UID_GID}" -v "${raiz}:/repo:ro" "${GITLEAKS_IMAGE}" \
    dir /repo --config /repo/deploy/ci/gitleaks-dir.toml --redact --no-banner --verbose
}

trivy_imagenes() {
  local tmp rc=0 img archivo
  local cache=(--tmpfs "/cache:size=2g,uid=$(id -u),gid=$(id -g)")
  if [[ "${TRIVY_CACHE_VOLUMEN:-0}" == "1" ]]; then
    asegurar_volumen "${VOL_TRIVY}"
    cache=(-v "${VOL_TRIVY}:/cache")
  fi
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '${tmp}'" RETURN
  # También la imagen de herramientas XML/PDF de los pasos xsd, firma y pdf.
  preparar_xml
  for img in "${IMAGENES_APP[@]}" "${XML_IMAGE}"; do
    if ! docker image inspect "${img}" >/dev/null 2>&1; then
      echo "falta ${img}: ejecutar 'docker compose build' antes" >&2
      return 1
    fi
    # Se analiza un tar exportado: Trivy no necesita el socket de Docker.
    archivo="${tmp}/$(echo "${img}" | tr '/:' '__').tar"
    docker save -o "${archivo}" "${img}"
    chmod 0644 "${archivo}"
    echo "-- trivy ${img}"
    docker run --rm --user "${UID_GID}" -e HOME=/tmp \
      "${cache[@]}" --tmpfs "/tmp:size=512m,uid=$(id -u),gid=$(id -g)" \
      -v "${tmp}:/imagenes:ro" "${TRIVY_IMAGE}" \
      image --cache-dir /cache --input "/imagenes/$(basename "${archivo}")" \
      --exit-code 1 --severity HIGH,CRITICAL --no-progress || rc=1
  done
  return "${rc}"
}

fallos=()
correr() {
  local nombre="$1"; shift
  titulo "${nombre}"
  if "$@"; then
    echo "OK: ${nombre}"
  else
    echo "FALLO: ${nombre}"
    fallos+=("${nombre}")
  fi
}

necesita_cargo=0
for p in "${pasos[@]}"; do
  case "${p}" in fmt|clippy|test|postgres|xsd|firma|pdf|test-set-simulado|audit|deny|bench) necesita_cargo=1 ;; esac
done
[[ ${necesita_cargo} -eq 1 ]] && preparar_cargo

for p in "${pasos[@]}"; do
  case "${p}" in
    fmt)      correr "cargo fmt --check" cargo_en_contenedor cargo fmt --all -- --check ;;
    clippy)   correr "cargo clippy" cargo_en_contenedor cargo clippy --workspace --all-targets --all-features --locked -- -D warnings ;;
    test)     correr "cargo test (RUSTFLAGS=-D warnings)" cargo_test ;;
    postgres) correr "integración con Postgres efímero (fe-store, fe-api, fe-worker punta a punta)" postgres_integracion ;;
    xsd)      correr "XSD de la DIAN (xmllint --nonet)" xsd_muestras ;;
    firma)    correr "firma XAdES y AttachedDocument (xmlsec1 --verify, sin red)" firma_muestras ;;
    pdf)      correr "representación gráfica (pdftotext + zbarimg, sin red)" pdf_muestras ;;
    test-set-simulado) correr "fe-cli test-set --simulado (sin red, con XSD)" test_set_simulado ;;
    audit)    correr "cargo audit" cargo_en_contenedor cargo audit --deny warnings ;;
    deny)     correr "cargo deny check" cargo_en_contenedor cargo deny --locked check ;;
    catalogos) correr "catálogos DIAN (--check)" python3 -I scripts/generar-catalogos.py --check ;;
    gitleaks) correr "gitleaks (dir)" gitleaks_dir ;;
    compose)  correr "docker compose config" docker compose -f docker-compose.yml config -q ;;
    trivy)    correr "trivy (HIGH,CRITICAL)" trivy_imagenes ;;
    sbom)     correr "SBOM con syft (en sbom/)" "${raiz}/scripts/sbom.sh" "${raiz}/sbom" "${IMAGENES_APP[@]}" ;;
    bench)    correr "benchmarks de las metas (FE_BENCH_CHECK=${BENCH_CHECK})" bench_metas ;;
    wal)      correr "archivo de WAL" "${raiz}/scripts/probar-wal.sh" ;;
    entrada) correr "certificado automático de la entrada" "${raiz}/scripts/probar-entrada.sh" ;;
    produccion) correr "producción de punta a punta" "${raiz}/scripts/probar-produccion.sh" ;;
    restauracion) correr "respaldo y restauración" "${raiz}/scripts/probar-restauracion.sh" ;;
    carga)    correr "carga k6 (200 solicitudes/s)" carga_k6 ;;
    *) echo "paso desconocido: ${p}" >&2; exit 2 ;;
  esac
done

titulo "resumen"
if [[ ${#fallos[@]} -gt 0 ]]; then
  printf 'FALLARON: %s\n' "${fallos[*]}"
  exit 1
fi
echo "Todos los pasos pasaron: ${pasos[*]}"
