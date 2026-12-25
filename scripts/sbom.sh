#!/usr/bin/env bash
# SBOM (lista de componentes) de las imágenes, en SPDX y CycloneDX, con syft.
#
#   scripts/sbom.sh <directorio de salida> <imagen>...
#
# Los crates de Rust salen de la lista que `cargo auditable` deja dentro del
# binario (Dockerfile): es exactamente lo compilado, no todo el Cargo.lock.
# syft corre sin red y lee un tar exportado: no necesita el socket de Docker.
set -euo pipefail

SYFT_IMAGE="${SYFT_IMAGE:-anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03}"

[[ $# -ge 2 ]] || { echo "uso: scripts/sbom.sh <directorio de salida> <imagen>..." >&2; exit 2; }
mkdir -p "$1"
salida="$(cd "$1" && pwd)"; shift
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

for img in "$@"; do
  nombre="$(basename "${img%%:*}")"
  docker save -o "${tmp}/imagen.tar" "${img}"
  chmod 0644 "${tmp}/imagen.tar"
  docker run --rm --network none --read-only --cap-drop ALL --user "$(id -u):$(id -g)" \
    --tmpfs "/tmp:size=512m,mode=1777" -e HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -v "${tmp}:/imagenes:ro" -v "${salida}:/salida" "${SYFT_IMAGE}" \
    scan "docker-archive:/imagenes/imagen.tar" --quiet \
    --source-name "${nombre}" \
    -o "spdx-json=/salida/${nombre}.spdx.json" -o "cyclonedx-json=/salida/${nombre}.cdx.json"
  crates="$(grep -o '"purl": *"pkg:cargo/[^"]*"' "${salida}/${nombre}.cdx.json" | sort -u | wc -l || true)"
  total="$(grep -o '"purl": *"pkg:[^"]*"' "${salida}/${nombre}.cdx.json" | sort -u | wc -l || true)"
  echo "${nombre}: ${total} paquetes, ${crates} crates de Rust"
  # Nuestros binarios siempre tienen crates: sin ellos el SBOM está incompleto.
  if [[ "${nombre}" =~ ^fe-(api|worker)$ && "${crates}" -lt 50 ]] || [[ "${total}" -eq 0 ]]; then
    echo "SBOM incompleto: ${img}" >&2
    exit 1
  fi
done
