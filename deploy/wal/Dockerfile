# Archivo de WAL: pg_receivewal y pg_basebackup de la misma versión que el
# servidor (17.12) y rclone para cifrar. Versiones de paquete fijadas.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache postgresql17=17.12-r1 postgresql17-client=17.12-r1 rclone=1.76.0-r0 \
        busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ssl_client=1.38.0-r13 \
    && adduser -D -u 65532 respaldo \
    && install -d -o 65532 -g 65532 -m 0700 /respaldos /cola
COPY wal.sh /usr/local/bin/wal
RUN chmod 0755 /usr/local/bin/wal
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/wal"]
CMD ["programar"]
