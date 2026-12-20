# Herramientas de los pasos `xsd`, `firma` y `pdf` (scripts/ci-local.sh y CI):
# xmllint (libxml2), xmlsec1 (verificación externa de la firma XAdES) y, para
# la representación gráfica, poppler-utils (pdfinfo, pdftotext, pdftoppm),
# zbar (zbarimg: lectura independiente del QR) e imagemagick (los
# decodificadores de imagen que usa zbarimg para leer el PNG).
# Imagen aparte y pequeña para no reconstruir fe-ci-tools. Sin red en uso:
# los pasos corren con --network none, xmllint con --nonet y los XSD se
# montan de solo lectura. Versiones de paquete fijadas.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# busybox (y busybox-binsh, ssl_client) 1.38.0-r13: corrige CVE-2026-124747
# (HIGH, wget) de la base 1.38.0-r9; Trivy analiza esta imagen.
RUN apk add --no-cache libxml2-utils=2.13.9-r5 xmlsec=1.3.11-r0 \
        poppler-utils=25.12.0-r1 zbar=0.23.93-r2 imagemagick=7.1.2.38-r0 \
        busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 \
    && adduser -D -u 10001 xml
USER 10001
ENTRYPOINT ["xmllint"]
