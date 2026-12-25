# Entrada HTTPS: nginx con su módulo ACME (Let's Encrypt). Sin root y sin
# capacidades: escucha en puertos altos. Versiones de paquete fijadas.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache nginx=1.30.9-r0 nginx-mod-http-acme=0.4.1-r9 \
        busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 \
    && adduser -D -u 65532 entrada \
    && install -d -o 65532 -g 65532 -m 0700 /data
COPY entrada.sh /usr/local/bin/entrada
COPY nginx.conf /etc/nginx/plantilla.conf
RUN chmod 0755 /usr/local/bin/entrada
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/entrada"]
