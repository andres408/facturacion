#!/bin/sh
# Valida con XSD los XML generados por las pruebas de fe-ubl
# (FE_UBL_XML_SALIDA=DIR cargo test -p fe-ubl --test generacion --test evento):
# facturas, notas y los eventos RADIAN 030-034 (ApplicationResponse).
#
#   scripts/validar-xsd.sh DIR
#
# POSIX sh + xmllint (libxml2-utils); lo usan el paso `xsd` de
# scripts/ci-local.sh (imagen deploy/ci/xml.Dockerfile) y el CI.
# xmllint corre con --nonet: los XSD salen de docs/dian/caja (solo lectura).
#
# Por cada documento NOMBRE hay dos archivos:
#   NOMBRE.xml                 tal cual sale del generador (sin firmar)
#   NOMBRE.firma-simulada.xml  con un ds:Signature de relleno en la ranura
#
# Comprobaciones:
#   1. firma simulada contra el XSD maindoc de la DIAN: debe validar.
#   2. sin firmar contra el mismo XSD: el único error permitido es el
#      ExtensionContent vacío de la ranura de la firma (el XSD exige un hijo).
#   3. firma simulada contra deploy/ci/xsd/*-DIAN.xsd (maindoc +
#      DIAN_UBL_Structures.xsd, que ningún XSD de la caja importa): valida
#      sts:DianExtensions. Único error permitido: la enumeración de
#      @schemeID de ProviderID / AuthorizationProviderID, que en el XSD es el
#      tipo de documento y el anexo (FAB22, FAB34) pide el DV del NIT; los
#      ejemplos oficiales de la DIAN fallan igual.
#
# Criterio estricto en todos los pasos:
#   - xmllint sale 0 (válido) o 3 (error de validación). Cualquier otro
#     código (4: el XSD no compila, 5: el XML no se pudo leer, ...) es FALLO.
#   - Cualquier "warning", "failed to load", "failed to compile" o "parser
#     error" en la salida es FALLO (p. ej. un import que no carga, con el que
#     sts:DianExtensions pasaría en modo lax sin validarse).
#   - Con código 3, todas las líneas deben ser la excepción permitida o el
#     resumen "fails to validate".
#
# Casos negativos (deben FALLAR; si alguno pasa, el paso falla), sobre copias
# temporales: una muestra sin sts:SoftwareSecurityCode, una envoltura XSD mal
# formada y una envoltura cuyo import de DIAN_UBL_Structures.xsd no carga.
#
# Qué NO valida: reglas del anexo (schematron: totales, CUFE, catálogos,
# rangos), la firma XAdES (Fase 3) ni el contenido semántico.
set -eu

raiz=$(cd "$(dirname "$0")/.." && pwd)
maindoc="${raiz}/docs/dian/caja/XSD/maindoc"
envolturas="${raiz}/deploy/ci/xsd"
dir=${1:?uso: validar-xsd.sh DIR}
minimo=${XSD_MINIMO:-10}

RANURA="ExtensionContent': Missing child element"
SCHEMEID="(ProviderID|AuthorizationProviderID)', attribute 'schemeID': \[facet 'enumeration'\]"

total=0
fallos=0
tmp=$(mktemp -d)
salida="${tmp}/salida.txt"
trap 'rm -rf "${tmp}"' EXIT
rc=0

# xmllint XSD XML: deja la salida en ${salida} y el código en ${rc}.
validar() {
  set +e
  xmllint --noout --nonet --schema "$1" "$2" >"${salida}" 2>&1
  rc=$?
  set -e
}

problemas_de_carga() {
  grep -q -i -E 'warning|failed to load|failed to compile|parser error' "${salida}"
}

# Líneas que no son la excepción $1 ni el resumen de xmllint.
lineas_extra() {
  grep -v -E "$1" "${salida}" | grep -v -E ' (fails to validate|validates)$' || true
}

# Paso 1: válido sin errores ni advertencias.
valido() {
  validar "$1" "$2"
  [ "${rc}" -eq 0 ] && ! problemas_de_carga
}

# Válido, o código 3 con solo la excepción $3 (y al menos una vez).
valido_salvo() {
  validar "$1" "$2"
  problemas_de_carga && return 1
  [ "${rc}" -eq 0 ] && return 0
  [ "${rc}" -eq 3 ] || return 1
  grep -q -E "$3" "${salida}" || return 1
  [ -z "$(lineas_extra "$3")" ]
}

fallo() {
  echo "FALLO: $* (xmllint código ${rc})"
  sed 's/^/    /' "${salida}" | head -20
  fallos=$((fallos + 1))
}

primero=""
for simulado in "${dir}"/*.firma-simulada.xml; do
  [ -e "${simulado}" ] || break
  nombre=$(basename "${simulado}" .firma-simulada.xml)
  crudo="${dir}/${nombre}.xml"
  tipo=$(grep -o -m1 -E '<(Invoice|CreditNote|DebitNote|ApplicationResponse)[ >]' "${simulado}" | head -n1 | tr -d '< >')
  if [ -z "${tipo}" ] || [ ! -f "${crudo}" ]; then
    echo "FALLO: ${nombre}: raíz desconocida o falta ${nombre}.xml"
    fallos=$((fallos + 1))
    continue
  fi
  total=$((total + 1))
  [ -z "${primero}" ] && [ "${tipo}" = "Invoice" ] && primero="${simulado}"
  xsd="${maindoc}/UBL-${tipo}-2.1.xsd"

  if valido "${xsd}" "${simulado}"; then
    echo "ok    ${nombre} (${tipo}, firma simulada, maindoc)"
  else
    fallo "${nombre}: firma simulada contra ${tipo} maindoc"
  fi

  # Sin firmar nunca valida: exige código 3 y solo el error de la ranura.
  if valido_salvo "${xsd}" "${crudo}" "${RANURA}" && [ "${rc}" -eq 3 ]; then
    echo "ok    ${nombre} (${tipo}, sin firmar: solo la ranura vacía)"
  else
    fallo "${nombre}: sin firmar, se esperaba solo el error de la ranura vacía"
  fi

  if valido_salvo "${envolturas}/${tipo}-DIAN.xsd" "${simulado}" "${SCHEMEID}"; then
    if [ "${rc}" -eq 0 ]; then
      echo "ok    ${nombre} (${tipo}, con DIAN_UBL_Structures)"
    else
      echo "ok    ${nombre} (${tipo}, con DIAN_UBL_Structures; solo @schemeID=DV, contradicción conocida del XSD)"
    fi
  else
    fallo "${nombre}: contra ${tipo}-DIAN.xsd (sts:DianExtensions)"
  fi
done

echo "documentos: ${total}, fallos: ${fallos}"

# --- Casos negativos: deben fallar -----------------------------------------
negativo() {
  # $1 descripción, $2 XSD, $3 XML
  if valido_salvo "$2" "$3" "${SCHEMEID}"; then
    echo "FALLO: caso negativo aceptado: $1"
    fallos=$((fallos + 1))
  else
    echo "ok    negativo rechazado (xmllint código ${rc}): $1"
  fi
}

if [ -n "${primero}" ]; then
  env_inv="${envolturas}/Invoice-DIAN.xsd"

  sin_ssc="${tmp}/sin-ssc.xml"
  sed -e 's#<sts:SoftwareSecurityCode[^>]*>[^<]*</sts:SoftwareSecurityCode>##' "${primero}" >"${sin_ssc}"
  if grep -q 'SoftwareSecurityCode' "${sin_ssc}"; then
    echo "FALLO: no se pudo quitar SoftwareSecurityCode de la copia"
    fallos=$((fallos + 1))
  else
    negativo "muestra sin sts:SoftwareSecurityCode" "${env_inv}" "${sin_ssc}"
  fi

  # Copias con rutas absolutas a la caja (las relativas no sirven en ${tmp}).
  absoluta="${tmp}/Invoice-DIAN-abs.xsd"
  sed -e "s#schemaLocation=\"[./]*docs/dian/caja/XSD/maindoc/#schemaLocation=\"${maindoc}/#" "${env_inv}" >"${absoluta}"
  if valido_salvo "${absoluta}" "${primero}" "${SCHEMEID}"; then
    echo "ok    control: la copia absoluta de la envoltura sí valida"
  else
    fallo "control: la copia absoluta de la envoltura no valida"
  fi

  mal_formado="${tmp}/Invoice-DIAN-mal-formado.xsd"
  sed -e '$d' "${absoluta}" >"${mal_formado}"
  negativo "envoltura XSD mal formada" "${mal_formado}" "${primero}"

  sin_import="${tmp}/Invoice-DIAN-sin-import.xsd"
  sed -e 's#DIAN_UBL_Structures\.xsd#NO_EXISTE_DIAN_UBL_Structures.xsd#' "${absoluta}" >"${sin_import}"
  negativo "envoltura cuyo import de DIAN_UBL_Structures.xsd no carga" "${sin_import}" "${primero}"
else
  echo "FALLO: no hay una factura para los casos negativos"
  fallos=$((fallos + 1))
fi

echo "fallos totales: ${fallos}"
if [ "${total}" -lt "${minimo}" ]; then
  echo "FALLO: se esperaban al menos ${minimo} documentos en ${dir}"
  exit 1
fi
[ "${fallos}" -eq 0 ]
