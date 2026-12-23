#!/bin/sh
# Verificación externa de la firma XAdES-EPES (criterio de salida de la
# Fase 3) sobre lo que escribe `FE_FIRMA_SALIDA=DIR cargo test -p fe-ubl
# --test firma`:
#
#   DIR/*.xml               firmados (factura, contingencia, NC, ND, sus
#                           AttachedDocument, attached-*.xml, y los eventos
#                           RADIAN evento-03x.xml)
#   DIR/cdata/*.xml         documento firmado que va en cada attached-*.xml
#   DIR/negativos/*.xml     deben FALLAR
#   DIR/solo-firma/*.xml    opcional (fe-crypto): solo xmlsec1, sin XSD
#                           (documento no canónico, RSA-SHA256/384/512), con
#                           su propia PKI en DIR/solo-firma/pki (cada proceso
#                           de prueba genera la suya)
#   DIR/pki/raiz.pem        confianza (CA de prueba generada en memoria)
#   DIR/pki/subordinada.pem intermedia
#   DIR/pki/crl.pem         CRL de la subordinada (revoca un certificado) y de la raíz
#
#   scripts/verificar-firma.sh DIR
#
# POSIX sh + xmlsec1 + xmllint (imagen deploy/ci/xml.Dockerfile); corre con
# --network none. Ninguna llave privada llega a disco: solo certificados y CRL.
#
# Comprobaciones:
#   1. xmlsec1 --verify con la raíz de prueba como única confianza, la
#      subordinada como intermedia y las CRL: "Verification status: OK".
#   2. xmllint --nonet contra el XSD maindoc de la DIAN: válido sin errores
#      (ya sin la firma simulada del paso `xsd`).
#   3. xmllint contra deploy/ci/xsd/*-DIAN.xsd: válido, salvo la contradicción
#      conocida de @schemeID (ver scripts/validar-xsd.sh).
#   3b. AttachedDocument: xmlsec1 sobre el contenedor, XSD maindoc
#      UBL-AttachedDocument-2.1.xsd y la factura extraída de su CDATA
#      (byte a byte la firmada) verifica también con xmlsec1.
#   4. Negativos: byte alterado (falla REFERENCE), digest de SignedProperties
#      cambiado (falla REFERENCE), certificado vencido y certificado revocado
#      (fallan al validar el certificado).
#   5. Controles de que cada negativo falla por la razón esperada: el
#      revocado verifica sin la CRL; el vencido verifica con
#      --verification-gmt-time dentro de su validez; un firmado no verifica
#      sin confianza ni con la subordinada como única raíz.
set -eu

raiz=$(cd "$(dirname "$0")/.." && pwd)
maindoc="${raiz}/docs/dian/caja/XSD/maindoc"
envolturas="${raiz}/deploy/ci/xsd"
dir=${1:?uso: verificar-firma.sh DIR}
minimo=${FIRMA_MINIMO:-10}
pki="${dir}/pki"

SCHEMEID="(ProviderID|AuthorizationProviderID)', attribute 'schemeID': \[facet 'enumeration'\]"

tmp=$(mktemp -d)
salida="${tmp}/salida.txt"
trap 'rm -rf "${tmp}"' EXIT
fallos=0
total=0
rc=0

for f in raiz.pem subordinada.pem crl.pem; do
  if [ ! -s "${pki}/${f}" ]; then
    echo "FALLO: falta ${pki}/${f}"
    exit 1
  fi
done

# xmlsec1 --verify con las opciones comunes; $@ = opciones extra + archivo.
xmlsec() {
  set +e
  xmlsec1 --verify --enabled-reference-uris empty,same-doc \
    --id-attr:Id "http://uri.etsi.org/01903/v1.3.2#:SignedProperties" \
    --id-attr:Id "http://www.w3.org/2000/09/xmldsig#:KeyInfo" \
    "$@" >"${salida}" 2>&1
  rc=$?
  set -e
}

confianza() {
  echo --trusted-pem "${pki}/raiz.pem" --untrusted-pem "${pki}/subordinada.pem"
}

verifica() {
  # shellcheck disable=SC2046
  xmlsec $(confianza) --crl-pem "${pki}/crl.pem" "$1"
  [ "${rc}" -eq 0 ] && grep -q '^Verification status: OK' "${salida}"
}

validar_xsd() {
  set +e
  xmllint --noout --nonet --schema "$1" "$2" >"${salida}" 2>&1
  rc=$?
  set -e
}

problemas_de_carga() {
  grep -q -i -E 'warning|failed to load|failed to compile|parser error' "${salida}"
}

fallo() {
  echo "FALLO: $* (código ${rc})"
  sed 's/^/    /' "${salida}" | head -20
  fallos=$((fallos + 1))
}

tipos=""
for xml in "${dir}"/*.xml; do
  [ -e "${xml}" ] || break
  nombre=$(basename "${xml}" .xml)
  tipo=$(grep -o -m1 -E '<(AttachedDocument|ApplicationResponse|Invoice|CreditNote|DebitNote)[ >]' "${xml}" | head -n1 | tr -d '< >')
  if [ -z "${tipo}" ]; then
    echo "FALLO: ${nombre}: raíz desconocida"
    fallos=$((fallos + 1))
    continue
  fi
  total=$((total + 1))
  tipos="${tipos} ${tipo}"
  case "${nombre}" in *contingencia*) tipos="${tipos} contingencia" ;; esac

  if verifica "${xml}"; then
    echo "ok    ${nombre} (${tipo}): xmlsec1 OK"
  else
    fallo "${nombre}: xmlsec1 no verifica"
  fi

  validar_xsd "${maindoc}/UBL-${tipo}-2.1.xsd" "${xml}"
  if [ "${rc}" -eq 0 ] && ! problemas_de_carga; then
    echo "ok    ${nombre} (${tipo}): XSD maindoc"
  else
    fallo "${nombre}: XSD maindoc"
  fi

  if [ "${tipo}" = AttachedDocument ]; then
    # El CDATA (factura firmada) debe ser idéntico al documento firmado del
    # mismo nombre y verificar por sí solo.
    origen="${dir}/cdata/${nombre#attached-}.xml"
    extraido="${tmp}/extraido.xml"
    awk 'BEGIN{RS="<!\\[CDATA\\["; ORS=""} NR==2 {sub(/\]\]>.*/, ""); print}' "${xml}" >"${extraido}"
    if [ -f "${origen}" ] && cmp -s "${origen}" "${extraido}"; then
      echo "ok    ${nombre} (${tipo}): CDATA idéntico a $(basename "${origen}")"
    else
      rc=1
      : >"${salida}"
      fallo "${nombre}: el CDATA no es byte a byte el documento firmado"
    fi
    if verifica "${extraido}"; then
      echo "ok    ${nombre} (${tipo}): xmlsec1 OK sobre la factura del CDATA"
    else
      fallo "${nombre}: la factura del CDATA no verifica"
    fi
    continue
  fi

  validar_xsd "${envolturas}/${tipo}-DIAN.xsd" "${xml}"
  extra=$(grep -v -E "${SCHEMEID}" "${salida}" | grep -v -E ' (fails to validate|validates)$' || true)
  if ! problemas_de_carga && { [ "${rc}" -eq 0 ] || { [ "${rc}" -eq 3 ] && [ -z "${extra}" ]; }; }; then
    echo "ok    ${nombre} (${tipo}): XSD con DIAN_UBL_Structures"
  else
    fallo "${nombre}: XSD ${tipo}-DIAN.xsd"
  fi
done

pki_doc=${pki}
pki="${dir}/solo-firma/pki"
for xml in "${dir}"/solo-firma/*.xml; do
  [ -e "${xml}" ] || break
  if verifica "${xml}"; then
    echo "ok    solo-firma/$(basename "${xml}"): xmlsec1 OK"
  else
    fallo "solo-firma/$(basename "${xml}"): xmlsec1 no verifica"
  fi
done

pki=${pki_doc}

for t in Invoice CreditNote DebitNote AttachedDocument ApplicationResponse contingencia; do
  case " ${tipos} " in
    *" ${t} "*) ;;
    *) echo "FALLO: falta un documento firmado de tipo ${t}"; fallos=$((fallos + 1)) ;;
  esac
done

# --- Negativos ---------------------------------------------------------------
negativo() {
  # $1 archivo, $2 razón esperada en la salida de xmlsec1 (regex) o vacío.
  n="${dir}/negativos/$1"
  if [ ! -f "${n}" ]; then
    echo "FALLO: falta el caso negativo $1"
    fallos=$((fallos + 1))
    return
  fi
  if verifica "${n}"; then
    echo "FALLO: caso negativo aceptado por xmlsec1: $1"
    fallos=$((fallos + 1))
  elif [ -n "$2" ] && ! grep -q -E "$2" "${salida}"; then
    fallo "caso negativo $1 rechazado por otra razón (se esperaba $2)"
  else
    echo "ok    negativo rechazado: $1 ($(grep -m1 '^Failure reason' "${salida}" || echo sin razón))"
  fi
}

negativo byte-alterado.xml 'Failure reason: REFERENCE'
negativo digest-signedprops.xml 'Failure reason: REFERENCE'
negativo certificado-vencido.xml 'Failure reason: KEY-NOT-FOUND'
negativo certificado-revocado.xml 'Failure reason: KEY-NOT-FOUND'
negativo attached-cdata-alterado.xml 'Failure reason: REFERENCE'

# --- Controles ---------------------------------------------------------------
control() {
  # $1 descripción, $2 0 = debe verificar, 1 = debe fallar; resto: xmlsec.
  desc=$1
  esperado=$2
  shift 2
  xmlsec "$@"
  if { [ "${esperado}" -eq 0 ] && [ "${rc}" -eq 0 ]; } || { [ "${esperado}" -ne 0 ] && [ "${rc}" -ne 0 ]; }; then
    echo "ok    control: ${desc}"
  else
    fallo "control: ${desc}"
  fi
}

primero=$(ls "${dir}"/*.xml 2>/dev/null | head -n1 || true)
if [ -n "${primero}" ]; then
  # shellcheck disable=SC2046
  control "el revocado verifica sin CRL (la CRL es la causa)" 0 $(confianza) "${dir}/negativos/certificado-revocado.xml"
  # shellcheck disable=SC2046
  control "el vencido verifica en 2020 (la fecha es la causa)" 0 --verification-gmt-time "2020-06-02 00:00:00" $(confianza) "${dir}/negativos/certificado-vencido.xml"
  control "sin confianza no verifica" 1 "${primero}"
  control "con la subordinada como única raíz no verifica" 1 --trusted-pem "${pki}/subordinada.pem" "${primero}"
fi

echo "documentos firmados: ${total}, fallos: ${fallos}"
if [ "${total}" -lt "${minimo}" ]; then
  echo "FALLO: se esperaban al menos ${minimo} documentos firmados en ${dir}"
  exit 1
fi
[ "${fallos}" -eq 0 ]
