# Herramientas XML de los pasos `xsd` y `firma` (scripts/ci-local.sh y CI):
# xmllint (libxml2) y xmlsec1 (verificación externa de la firma XAdES).
# Imagen aparte y pequeña para no reconstruir fe-ci-tools. Sin red en uso:
# los pasos corren con --network none, xmllint con --nonet y los XSD se
# montan de solo lectura. Versiones de paquete fijadas.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache libxml2-utils=2.13.9-r5 xmlsec=1.3.11-r0 \
    && adduser -D -u 10001 xml
USER 10001
ENTRYPOINT ["xmllint"]
