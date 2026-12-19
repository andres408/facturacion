# Herramientas XML del paso `xsd` (scripts/ci-local.sh y CI): solo xmllint.
# Imagen aparte y pequeña para no reconstruir fe-ci-tools. Sin red en uso:
# xmllint corre con --nonet y los XSD se montan de solo lectura.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache libxml2-utils=2.13.9-r5 \
    && adduser -D -u 10001 xml
USER 10001
ENTRYPOINT ["xmllint"]
