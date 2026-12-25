#!/usr/bin/env bash
# Pruebas de seguridad de caja negra contra el stack de desarrollo local
# (docker compose up). Solo habla con 127.0.0.1 y los contenedores del proyecto,
# salvo una conexión TCP vacía a 1.1.1.1 para medir la salida; no emite documentos ni cambia datos. Dura menos de un minuto.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "== API"
fallos=0
python3 -I - <<'PY' || fallos=1
import json, pathlib, socket, sys, time
PUERTO = 8080
TOKEN = pathlib.Path("secrets/fe_api_token_dev.txt").read_text().strip()
DOC = "/v1/documentos/00000000-0000-4000-8000-000000000000"
fallos = []

def leer(datos, espera=5):
    """Envía bytes y devuelve todo lo recibido hasta que se cierre o venza."""
    s = socket.create_connection(("127.0.0.1", PUERTO), timeout=espera)
    try:
        r = b""
        try:
            s.sendall(datos)
            while len(r) < 1 << 20:
                p = s.recv(65536)
                if not p:
                    break
                r += p
        except (TimeoutError, ConnectionError):
            pass
    finally:
        s.close()
    return r

def crudo(datos):
    """(estado, cabeceras en minúscula, cuerpo) de la primera respuesta."""
    r = leer(datos)
    cab, _, cuerpo = r.partition(b"\r\n\r\n")
    lineas = cab.decode("latin1").split("\r\n")
    estado = int(lineas[0].split()[1]) if lineas[0].startswith("HTTP/") else 0
    return estado, {k.lower(): v.strip() for k, _, v in (x.partition(":") for x in lineas[1:])}, cuerpo

def pedir(metodo, ruta, cab=(), cuerpo=b"", token=TOKEN, reintentar=True):
    h = [f"{metodo} {ruta} HTTP/1.1", "Host: localhost", "Connection: close"]
    if token is not None:
        h.append(f"Authorization: Bearer {token}")
    if cuerpo:
        h.append(f"Content-Length: {len(cuerpo)}")
    for _ in range(20):
        resp = crudo("\r\n".join([*h, *cab]).encode("latin1") + b"\r\n\r\n" + cuerpo)
        if resp[0] != 429 or not reintentar:
            break
        time.sleep(1)  # cupo agotado (p. ej. por la corrida anterior)
    return resp

def comprobar(nombre, ok, detalle=""):
    print(("ok    " if ok else "FALLO ") + nombre + ("" if ok else f"  -> {detalle}"))
    if not ok:
        fallos.append(nombre)

JSON = ("Content-Type: application/json",)

# Autenticación: toda ruta de /v1 exige credencial, sin distinguir cuáles existen.
e, h, c = pedir("GET", DOC, token=None)
comprobar("sin credencial: 401", e == 401, e)
for m, r in [("POST", "/v1/facturas"), ("POST", "/v1/notas-credito"), ("POST", "/v1/notas-debito"),
             ("GET", DOC + "/xml"), ("GET", DOC + "/pdf"), ("GET", DOC + "/attached"),
             ("POST", DOC + "/transcripcion"), ("POST", DOC + "/eventos-recibidos"),
             ("GET", "/v1/contingencia"), ("POST", "/v1/contingencia"), ("POST", "/v1/contingencia/restablecer"),
             ("POST", "/v1/recepcion"),
             ("GET", "/v1/recepcion/00000000-0000-4000-8000-000000000000"), ("POST", "/v1/recepcion/1/eventos")]:
    e, _, _ = pedir(m, r, token=None)
    comprobar(f"sin credencial {m} {r.replace(DOC, '/v1/documentos/{id}')}", e == 401, e)
for n, t in [("alterado", TOKEN[:-1] + ("0" if TOKEN[-1] != "0" else "1")), ("vacío", ""), ("con espacio", TOKEN + " x"),
             ("enorme", "a" * 7000)]:
    e, _, _ = pedir("GET", DOC, token=t)
    comprobar(f"token {n}: rechazado", e in (400, 401, 431), e)
e, _, _ = pedir("GET", DOC + "?access_token=" + "x" * 40, token=None)
comprobar("token en la URL: no se acepta", e == 401, e)
e, _, _ = pedir("GET", DOC)
comprobar("token válido sin emisor: 403", e == 403, e)

# Entrada hostil: siempre 4xx, sin detalles internos.
hostiles = [
    ("inyección SQL en el id", "GET", "/v1/documentos/1'%20OR%20'1'='1", (), b""),
    ("recorrido de rutas", "GET", "/v1/documentos/..%2f..%2f..%2fetc%2fpasswd/xml", (), b""),
    ("byte nulo", "GET", "/v1/documentos/%00", (), b""),
    ("JSON inválido", "POST", "/v1/facturas", (*JSON, "Idempotency-Key: seg-1"), b"{"),
    ("JSON muy anidado", "POST", "/v1/facturas", (*JSON, "Idempotency-Key: seg-2"), b"[" * 200000),
    ("tipo de contenido XML", "POST", "/v1/facturas", ("Content-Type: application/xml", "Idempotency-Key: seg-3"),
     b'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'),
    ("método TRACE", "TRACE", "/health", (), b""),
    ("método inesperado", "DELETE", DOC, (), b""),
]
fuga = [b"sqlx", b"postgres", b"panicked", b"/app/", b"crates/", b"root:x:", b"minio", b"SELECT "]
for n, m, r, cab, cuerpo in hostiles:
    e, h, c = pedir(m, r, cab, cuerpo)
    comprobar(f"{n}: rechazado sin detalles", 400 <= e < 500 and not any(f in c for f in fuga), (e, c[:200]))
e, _, _ = pedir("POST", "/v1/facturas", (*JSON, "Idempotency-Key: seg-5", f"Content-Length: {(1 << 20) + 1}"))
comprobar("cuerpo declarado de más de 1 MiB: 413", e == 413, e)
# Dos longitudes contradictorias: lo que sigue no debe tratarse como otra petición.
r = leer(f"POST /v1/facturas HTTP/1.1\r\nHost: l\r\nAuthorization: Bearer {TOKEN}\r\n{JSON[0]}\r\nIdempotency-Key: seg-6\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /health HTTP/1.1\r\nHost: l\r\n\r\n".encode())
comprobar("Content-Length con chunked (smuggling): una sola respuesta", r.count(b"HTTP/1.1 ") == 1, r[:600])
e, _, _ = crudo(b"GET /health HTTP/1.1\r\nHost: l\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab")
comprobar("dos Content-Length distintos: 400", e == 400, e)

# Cabeceras de respuesta.
for n, args in [("401", dict(token=None)), ("403", {})]:
    e, h, _ = pedir("GET", DOC, **args)
    comprobar(f"{n} con Cache-Control: no-store", "no-store" in h.get("cache-control", ""), h)
    comprobar(f"{n} con X-Content-Type-Options: nosniff", h.get("x-content-type-options") == "nosniff", h)
    comprobar(f"{n} sin versión del servidor ni CORS", not {"server", "x-powered-by", "access-control-allow-origin"} & set(h), h)
e, _, _ = pedir("GET", "/metrics", token=None)
comprobar("/metrics no publicado", e == 404, e)

# Conexiones lentas: se cierran solas y no impiden atender a otros.
lentas = [socket.create_connection(("127.0.0.1", PUERTO), timeout=40) for _ in range(100)]
for s in lentas:
    s.sendall(b"GET /health HTTP/1.1\r\nHost: l\r\nX-")
t = time.monotonic()
e, _, _ = pedir("GET", "/health", token=None)
comprobar("100 conexiones a medias: /health responde", e == 200 and time.monotonic() - t < 2, e)
try:
    while lentas[0].recv(4096):
        pass
    cerrada = True
except ConnectionError:
    cerrada = True
except TimeoutError:
    cerrada = False
comprobar("una conexión a medias se cierra en menos de 40 s", cerrada)
for s in lentas:
    s.close()

# Fuerza bruta (al final: agota el cupo anónimo de esta IP).
estados = [pedir("GET", DOC, token="fe_x_" + "0" * 32, reintentar=False)[0] for _ in range(300)]
comprobar("fuerza bruta de tokens: 429", 429 in estados, sorted(set(estados)))
sys.exit(1 if fallos else 0)
PY

echo "== contenedores"
nota() { if [[ "$1" == 0 ]]; then echo "ok    $2"; else echo "FALLO $2"; fallos=1; fi; }
mapfile -t ids < <(docker compose ps -q)
faltan="$(comm -23 <(docker compose config --services | grep -vxE 'fe-migrar|minio-init|minio-permisos|fe-wal-preparar' | sort) \
  <(docker compose ps --services --status running | sort))"
[[ -z "${faltan}" ]] && r=0 || r=1; nota "$r" "todos los servicios en marcha ${faltan}"
[[ $r == 0 ]] || exit 1
puertos="$(docker inspect -f '{{$n := .Name}}{{range $p, $h := .NetworkSettings.Ports}}{{range $h}}{{$n}} {{$p}} {{.HostIp}}{{println}}{{end}}{{end}}' "${ids[@]}" | sed '/^$/d')"
# fe-api siempre publica: si no aparece, la consulta no sirvió.
grep -q 'fe-api.* 127\.0\.0\.1$' <<< "${puertos}" && ! grep -qv ' 127\.0\.0\.1$' <<< "${puertos}" && r=0 || r=1
nota "$r" "puertos publicados solo en 127.0.0.1"
! grep -qE 'postgres|vault|minio|fe-worker|fe-respaldo' <<< "${puertos}" && r=0 || r=1
nota "$r" "Postgres, Vault, MinIO, el worker y el respaldo sin puerto en el equipo"

# Conexión TCP a internet desde la red de $1: "sale", "no" o vacío si no se
# pudo medir.
sale() { docker run --rm --network "$1" "${BUSYBOX}" sh -c 'nc -z -w 5 1.1.1.1 443 2>/dev/null && echo sale || echo no' 2>/dev/null || true; }
BUSYBOX=busybox:1.38.0@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5
if [[ "$(sale bridge)" == sale ]]; then
  for id in "${ids[@]}"; do
    [[ "$(sale "container:${id}")" == no ]] && r=0 || r=1
    nota "$r" "sin salida a internet: $(docker inspect -f '{{.Name}}' "${id}")"
  done
else
  nota 1 "no se pudo comprobar la salida: este equipo no tiene internet"
fi
docker inspect -f \
  '{{.Name}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.HostConfig.SecurityOpt}} {{.HostConfig.PidsLimit}} {{.HostConfig.Memory}} {{.Config.User}}' "${ids[@]}" \
  | awk '$2 != "false" || $3 != "true" || $4 != "[ALL]" || $5 != "[]" || $6 != "[no-new-privileges:true]" || $7 + 0 <= 0 || $8 + 0 <= 0 || $9 == "" || $9 ~ /^(0|root)(:|$)/ { print "FALLO endurecimiento:", $0; mal = 1 } END { exit mal || NR == 0 }' && r=0 || r=1
nota "$r" "todos sin privilegios, de solo lectura, sin capacidades, con límites y sin root"
exit "${fallos}"
