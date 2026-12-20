#!/bin/sh
# Verificación externa de la representación gráfica (paso `pdf` de
# scripts/ci-local.sh y del CI), con herramientas que no son las nuestras:
#
#   - pdfinfo: el PDF es legible y su número de páginas;
#   - pdftotext: cada texto de <n>.esperado aparece en el texto extraído
#     (contenido mínimo: título, número, CUFE, emisor, adquirente, totales,
#     resolución, leyenda del proveedor);
#   - pdftoppm + zbarimg: en CADA página hay un QR (anexo §11.7, pág. 676)
#     y decodifica exactamente a <n>.qr (contenido de §11.7, pág. 673-675).
#
# Uso: verificar-pdf.sh <dir> (con <n>.pdf, <n>.qr y <n>.esperado). Corre
# sin red (--network none) en la imagen fe-xml-tools (poppler-utils, zbar).
set -eu

dir="${1:?uso: verificar-pdf.sh <dir>}"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
fallos=0
total=0

for pdf in "${dir}"/*.pdf; do
  [ -e "${pdf}" ] || { echo "no hay PDF en ${dir}" >&2; exit 1; }
  n="$(basename "${pdf}" .pdf)"
  total=$((total + 1))
  antes="${fallos}"
  paginas="$(pdfinfo "${pdf}" | awk '/^Pages:/ {print $2}')"
  if [ -z "${paginas}" ] || [ "${paginas}" -lt 1 ]; then
    echo "FALLO ${n}: pdfinfo no lo lee" >&2; fallos=$((fallos + 1)); continue
  fi
  # -q: sin avisos de fuentes no incrustadas (las 14 estándar del PDF no hacen
  # falta para extraer texto ni para el QR, que son rectángulos).
  pdftotext -q -enc UTF-8 "${pdf}" "${tmp}/${n}.txt"
  while IFS= read -r esperado || [ -n "${esperado}" ]; do
    [ -n "${esperado}" ] || continue
    if ! grep -qF -- "${esperado}" "${tmp}/${n}.txt"; then
      echo "FALLO ${n}: pdftotext no encuentra '${esperado}'" >&2
      fallos=$((fallos + 1))
    fi
  done < "${dir}/${n}.esperado"
  pdftoppm -q -r 150 -png "${pdf}" "${tmp}/${n}"
  i=0
  for png in "${tmp}/${n}"-*.png; do
    i=$((i + 1))
    if ! zbarimg --quiet --raw -Sdisable -Sqrcode.enable "${png}" > "${tmp}/${n}.leido" 2>/dev/null; then
      echo "FALLO ${n}: página ${i} sin QR legible" >&2
      fallos=$((fallos + 1)); continue
    fi
    # zbarimg agrega un salto de línea al final.
    if [ "$(cat "${tmp}/${n}.leido")" != "$(cat "${dir}/${n}.qr")" ]; then
      echo "FALLO ${n}: el QR de la página ${i} no coincide" >&2
      diff "${dir}/${n}.qr" "${tmp}/${n}.leido" >&2 || true
      fallos=$((fallos + 1))
    fi
  done
  if [ "${i}" -ne "${paginas}" ]; then
    echo "FALLO ${n}: ${i} imágenes para ${paginas} páginas" >&2
    fallos=$((fallos + 1))
  fi
  if [ "${fallos}" -eq "${antes}" ]; then
    echo "ok ${n}: ${paginas} página(s), textos y QR en cada página"
  fi
done

echo "PDF verificados: ${total}, fallos: ${fallos}"
[ "${fallos}" -eq 0 ]
