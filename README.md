# Facturación electrónica DIAN (Rust + Docker)

Monolito modular en Rust: un workspace Cargo con crates de librería y dos
binarios (`fe-api`, `fe-worker`). Requisitos y plan por fases en
[requisitos_proyecto_facturacion_docker_rust.md](requisitos_proyecto_facturacion_docker_rust.md).

Estado: **Fase 5 (persistencia, API y worker)** sobre las Fases 0 (Preparación), 1 (Dominio y cálculos), 2 (UBL y CUFE/CUDE), 3 (firma XAdES-EPES) y 4 (cliente DIAN). El flujo completo (API → worker → DIAN → PDF + AttachedDocument → correo) está probado contra el simulador DIAN y un SMTP de prueba; el envío real a habilitación espera los datos del usuario (`docs/habilitacion.md`).

## Estructura

| Ruta | Contenido |
| --- | --- |
| `crates/fe-domain` | Dominio (Fase 1): factura, notas, tercero (NIT con DV), líneas, impuestos, retenciones, medios de pago; catálogos DIAN; totales y redondeo half-even con `rust_decimal`; `validar_totales` con las holguras del anexo |
| `crates/fe-crypto` | CUFE, CUDE y `SoftwareSecurityCode` (SHA-384, anexo §11); clave técnica y PIN en `secrecy` (sin `Debug`/`Display`/serde); C14N 1.0 inclusiva y exclusiva; firma y verificación XAdES-EPES (`xades`); `trait Signer` con firmador `.p12` local y Vault Transit; WS-Security para SOAP 1.2 (`wss`); X.509, cadena y CRL (`x509`) |
| `crates/fe-ubl` | Generador UBL 2.1 en streaming (`Invoice`, `CreditNote`, `DebitNote`) con `quick-xml`; lector sin DTD ni entidades (XXE); `verificar_cufe` |
| `crates/fe-dian` | Cliente SOAP 1.2 de los 8 métodos del web service (anexo §7) con WS-Security, TLS con anclas fijadas, reintentos con backoff y jitter, semáforo y circuit breaker; ZIP determinista y nombres de archivo del anexo; secretos desde archivos o Vault KV; simulador DIAN (feature `simulador`) |
| `crates/fe-cli` | `fe-cli test-set`, `numeracion`, `estado` (habilitación; `--simulado` con la feature `simulado`) |
| `crates/fe-store` | Postgres con `sqlx` (migraciones versionadas, consultas sin macros): emisores, rangos, documentos con máquina de estados, adquirentes con PII cifrada, artefactos, outbox, idempotencia y auditoría encadenada; consecutivos sin huecos (`FOR UPDATE`); roles `fe_migrador`/`fe_api`/`fe_worker`; almacén de objetos (MinIO/S3 WORM o memoria) |
| `crates/fe-pdf` | Representación gráfica: PDF 1.4 determinista propio (fuentes estándar, sin dependencias de PDF) con el QR de §11.7 en todas las páginas; datos solo del XML firmado y del `ApplicationResponse` |
| `crates/fe-api` | API `axum` sobre `hyper`: `POST /v1/facturas`, `/v1/notas-credito`, `/v1/notas-debito` (con `Idempotency-Key`), `GET /v1/documentos/{id}` (`/xml`, `/pdf`, `/attached`; los dos últimos 409 hasta que la DIAN acepta), `POST /v1/documentos/{id}/transcripcion` (corrige una 03 rechazada), `/health`, `/ready`; `/metrics` en un listener interno aparte; API key por emisor; límite de tasa, de conexiones y de cuerpo; errores RFC 9457; `fe-api --migrar` |
| `crates/fe-worker` | Worker: outbox con lease renovable (`SKIP LOCKED`), `SendBillSync` fuera de transacción, reconciliación de inciertos con `GetStatus`, PDF + `AttachedDocument` firmado, correo `lettre` (TLS, idempotente por documento), purga de idempotencia, `/health` y `/metrics` internos |
| `Dockerfile` | Multi-etapa con `cargo-chef`, musl estático, `distroless/static:nonroot` (`--build-arg BIN=fe-api\|fe-worker`) |
| `docker-compose.yml` | Stack de desarrollo |
| `deploy/` | Configuración de otel-collector, Prometheus, Alertmanager, Loki, Grafana, respaldos y la imagen de herramientas de CI |
| `scripts/` | `generar-secretos-dev.sh`, `ci-local.sh`, `generar-catalogos.py`, `probar-restauracion.sh` |
| `docs/dian/caja/` | Caja de herramientas DIAN v1.9 (solo lectura; ver `docs/dian/README.md`) |

## Requisitos del host

Solo Docker (>= 25) con Compose v2+. No hace falta Rust en el host: todo
compila dentro de contenedores.

## Desarrollo

```bash
# 1. Secretos de desarrollo aleatorios (archivos en secrets/, ignorados por git)
scripts/generar-secretos-dev.sh

# 2. Levantar el stack
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/health   # -> ok
curl -fsS http://127.0.0.1:8080/ready    # -> ready

# UI opcional (perfil "ui"): Grafana en http://127.0.0.1:3000, usuario admin,
# contraseña en secrets/grafana_admin_password.txt; mailpit (correos que
# enviaría el worker) en http://127.0.0.1:8025
docker compose --profile ui up -d

# 3. Bajar el stack (los volúmenes se conservan; no usar -v salvo que se
#    quiera borrar los datos de desarrollo)
docker compose down            # con Grafana: docker compose --profile ui down
```

Variables opcionales del host (puertos): `FE_API_HOST_PORT` (8080),
`GRAFANA_HOST_PORT` (3000), `MAILPIT_UI_HOST_PORT` (8025).

### Notas del stack de desarrollo

- Red `backend` con `internal: true` (sin salida a internet). Por defecto solo
  `fe-api` publica puerto al host, en `127.0.0.1`; Grafana solo con
  `--profile ui`, también en `127.0.0.1`.
- Sin root: `postgres` corre como 70:70 y `minio` como 10001:10001, ambos con
  `read_only`, `cap_drop: [ALL]` y `no-new-privileges`. El init de un solo uso
  `minio-permisos` (busybox, solo `CAP_CHOWN`) entrega el volumen de MinIO a
  ese UID. `minio-init` pasa las credenciales por `MC_HOST_local` (entorno),
  no por argv.
- `fe-api`/`fe-worker`: `read_only`, `cap_drop: [ALL]`, `no-new-privileges`,
  usuario 65532, límite de 128/192 MB. El healthcheck usa
  `servicio --healthcheck` porque la imagen distroless no tiene `curl`.
- `mailpit` (SMTP de desarrollo, fijado por digest): solo red interna, sin
  root, `read_only`; su UI se publica en `127.0.0.1:8025` únicamente con
  `--profile ui` (reenvío `socat` fijado por digest).
- **Vault corre en modo dev: solo desarrollo** (en memoria, sin sellar, sin
  TLS). El token raíz se toma de `secrets/vault_root_token.txt` y llega al
  binario por `VAULT_DEV_ROOT_TOKEN_ID` (no en argv); las líneas del log que lo
  contienen se reemplazan por `[REDACTADO]`. Rotarlo:
  `scripts/generar-secretos-dev.sh --forzar vault_root_token && docker compose up -d --force-recreate vault`.
- MinIO: el servicio `minio-init` crea el bucket `fe-documentos` con Object
  Lock. En desarrollo la retención por defecto es `GOVERNANCE` de 1 día; en
  producción debe ser `COMPLIANCE` y al menos 5 años (recomendado 10).
- **Riesgo de cadena de suministro (MinIO):** MinIO dejó de publicar imágenes
  oficiales en Docker Hub y Quay (los repositorios `minio/minio` y `minio/mc`
  ya no existen). Se usan las compilaciones comunitarias `pgsty/minio` y
  `pgsty/mc` (proyecto Pigsty), fijadas por tag y digest. Antes de producción:
  compilar MinIO desde el código fuente en un pipeline propio, o cambiar a un
  almacén S3 gestionado con Object Lock.

## Dominio y catálogos (`fe-domain`)

- Reglas de cálculo y redondeo: documentación del crate (`crates/fe-domain/src/lib.rs`).
- Catálogos grandes (unidades, municipios, departamentos, monedas, países,
  medios de pago) generados desde `docs/dian/caja`:

```bash
python3 -I scripts/generar-catalogos.py          # regenera src/catalogos/generado/ y CATALOGOS.md
python3 -I scripts/generar-catalogos.py --check  # falla si están desactualizados
```

  Una prueba compara el SHA-256 de cada `.gc`/`.xlsx` con el registrado en el
  archivo generado. Diferencias entre `.gc` y `.xlsx`: `crates/fe-domain/CATALOGOS.md`.
- Vectores oficiales: `crates/fe-domain/tests/ejemplos_dian.rs` recalcula los
  XML de ejemplo de la DIAN. Informe completo:
  `cargo test -p fe-domain --test ejemplos_dian -- --ignored --nocapture informe_completo`.
  Los que se reproducen exacto se generan además como UBL con `fe-ubl` y se
  comparan con los totales declarados del XML oficial.

## UBL y CUFE (`fe-ubl`, `fe-crypto`)

- Estructura generada, formatos y política de logs: documentación de
  `crates/fe-ubl/src/lib.rs`; fórmulas y vectores: `crates/fe-crypto/src/lib.rs`.
- El segundo `ext:UBLExtension` lleva un `ext:ExtensionContent` vacío
  (`fe_ubl::RANURA_FIRMA`) para la firma de la Fase 3. Nada debe modificar el
  XML después de firmarlo.
- Vectores de los XML de ejemplo de la DIAN: `crates/fe-ubl/tests/ejemplos_cufe.rs`.
- Benchmark (fuera del CI): `cargo bench -p fe-ubl --bench generar`.
- Paso `xsd`: las pruebas escriben una muestra de XML
  (`FE_UBL_XML_SALIDA=DIR`) y `scripts/validar-xsd.sh` la valida con
  `xmllint --nonet` contra los XSD de `docs/dian/caja/XSD/maindoc` (con y sin
  `DIAN_UBL_Structures.xsd`, envolturas en `deploy/ci/xsd/`). Qué valida y qué
  no: cabecera del script. No valida las reglas del schematron de la DIAN
  (XSLT 3.0, requiere Saxon).

## Firma XAdES-EPES (`fe-crypto`, `fe-ubl`)

- Estructura, política (v2, hash SHA-256 del PDF oficial) y páginas del anexo:
  documentación de `crates/fe-crypto/src/xades.rs`.
- El generador de `fe-ubl` emite XML ya canónico (C14N 1.0, ver
  `crates/fe-ubl/src/escritor.rs`); `XmlGenerado::firmar` /
  `firmar_async` inserta el `ds:Signature` en la ranura por *splice*, sin
  volver a serializar, y exige que la fecha de firma (`-05:00`) sea
  `cbc:IssueDate` (FAD09e). `verificar_firma` revisa los tres digests,
  `SignatureValue`, `SigningCertificate`, cadena, vigencia, CRL, no repudio,
  política, rol y fecha, con errores tipados.
- Firmadores (`trait Signer`, bloqueante; desde `tokio` usar `spawn_blocking`):

| Feature de `fe-crypto` | Firmador | Uso |
| --- | --- | --- |
| `firma-local` (off) | `FirmadorP12Local` (`.p12` + contraseña en `SecretString`) | solo desarrollo |
| `firma-vault` (off) | `FirmadorVaultTransit` (`/v1/transit/sign/<llave>/sha2-256`, `prehashed`, `pkcs1v15`) | producción; llave no exportable, certificado por CSR de Transit |
| `pruebas` (off) | PKI de prueba en memoria (raíz, subordinada, CRL, firmantes vigente/vencido/revocado) | pruebas, benchmark y paso `firma` |

- `X509IssuerName` en RFC 4514: coincide con los ejemplos firmados de la caja
  (29 byte a byte y 9 en formato .NET normalizado;
  `crates/fe-crypto/tests/ejemplos_firma.rs`).
- Cadena de certificados: solo sha256/384/512WithRSA y RSA >= 2048 en hoja,
  intermedios y raíz (Regla-2, pág. 648); `AnclaConfianza::nueva` exige CRL
  vigente (la más reciente de cada emisor) y la forma sin CRL es
  `AnclaConfianza::sin_crl_solo_desarrollo`. Tras firmar se verifica la
  firma con el certificado (detecta una llave que no corresponde, p. ej. una
  rotación en Vault; `ConfigVault::version_llave` fija `key_version`).
- Criptografía con `aws-lc-rs` (sin el crate `rsa`, RUSTSEC-2023-0071).
  PKCS#11 (HSM): solo diseño, en `crates/fe-crypto/src/firmador.rs`.
- Prueba contra el Vault de desarrollo del stack (ignorada por defecto):

```bash
# Desde un contenedor en la red facturacion_backend, con el token montado
# de solo lectura (nunca en variables ni en logs):
FE_VAULT_URL=http://vault:8200 FE_VAULT_TOKEN_ARCHIVO=/run/secrets/vault_token \
  cargo test --offline -p fe-crypto --features firma-vault,pruebas --test vault -- --ignored
```

- Paso `firma`: las pruebas firman la muestra (factura, contingencia, NC, ND)
  y casos negativos con la PKI de prueba (`FE_FIRMA_SALIDA=DIR`; solo
  certificados y CRL llegan a disco) y `scripts/verificar-firma.sh` los
  verifica con `xmlsec1 --verify` y los XSD, sin red.
- Benchmark (fuera del CI): `cargo bench -p fe-crypto --features pruebas --bench firmar`.

## Cliente DIAN y set de pruebas (`fe-dian`, `fe-cli`)

- Métodos, códigos, límites, nombres de archivo y supuestos (con páginas del
  anexo): documentación de `crates/fe-dian/src/lib.rs`. Respuestas de ejemplo
  del anexo como fixtures en `crates/fe-dian/tests/fixtures/anexo/`.
- Reintentos solo ante errores transitorios (conexión, timeout, HTTP 5xx);
  un rechazo de validación nunca se reintenta. Un lote asíncrono que pudo
  llegar (timeout, 5xx) nunca se reenvía: `fe-cli` lo reconcilia por CUFE.
  Un envío síncrono sin respuesta se reenvía solo si varias consultas
  `GetStatus` espaciadas dicen que no llegó; un reenvío respondido con la
  regla 90 (duplicado) devuelve el estado del original.
- El ambiente del XML (`ProfileExecutionID`) debe coincidir con el destino;
  `SendTestSetAsync` solo existe en habilitación.
- Simulador (`fe_dian::simulador`, solo pruebas y CI): verifica el sobre
  WS-Security, abre el ZIP, verifica la firma XAdES con la CA de prueba,
  recalcula el CUFE/CUDE y responde como la DIAN (`00` / `99` con reglas).
  Escenarios: aceptado, rechazo por regla, timeout, 503 intermitente,
  respuesta lenta, duplicado, SOAP Fault, firma inválida.
- Habilitación paso a paso (secretos, numeración, set de pruebas, dónde
  quedan las respuestas): [docs/habilitacion.md](docs/habilitacion.md).

```bash
# Set de pruebas contra el simulador (lo que corre el CI):
cargo run -p fe-cli --features simulado -- --simulado test-set --xsd-raiz . --salida /tmp/set
```

## Persistencia y API (`fe-store`, `fe-api`)

- Esquema, decisiones (consultas sin macros, consecutivos, roles, PII) y
  orden seguro de la emisión: documentación de `crates/fe-store/src/lib.rs`
  y `crates/fe-api/src/emision.rs`. Variables de entorno:
  `crates/fe-api/src/servicios.rs`.
- El compose corre `fe-migrar` (un solo uso, `fe-api --migrar`): crea los
  roles `fe_migrador`, `fe_api` y `fe_worker` con las contraseñas de
  `secrets/` y aplica las migraciones. `fe-api` se conecta como `fe_api`
  (emite y lee; no cambia estados ni lee la PII cifrada) y `fe-worker` como
  `fe_worker` (estados, outbox, artefactos, correo del adquirente, purga de
  idempotencia; no numera). `/ready` solo da 200 con el esquema esperado.
- Compartimentos: un pool de emisión (`FE_PG_POOL_MAX`) con un semáforo de
  emisiones menor que él (`FE_API_EMISIONES_MAX`; 503 si no hay turno a
  tiempo) y un pool aparte para lecturas, idempotencia, `/ready` y métricas
  (`FE_PG_POOL_LECTURAS_MAX`): una firma lenta no tumba los GET.
- **XML firmado en la base, subida diferida a MinIO** (migración
  `20261224000001_xml_en_base`): la emisión guarda el XML en
  `artefactos.contenido` dentro de su transacción y no habla con MinIO. Un
  MinIO lento o caído ya no alarga el bloqueo del rango ni impide emitir
  (201), y un `COMMIT` fallido no deja objetos huérfanos. El worker
  (`crates/fe-worker/src/subidas.rs`, tarea propia fuera del outbox) reclama
  los pendientes con `FOR UPDATE SKIP LOCKED` y lease, verifica el SHA-256,
  sube con `If-None-Match: *` (repetir la subida es idempotente; otro
  contenido en la llave es error `objeto_distinto` y no se confirma), marca
  `subido_en` y libera los bytes de la base (`FE_WORKER_LIBERAR_XML=0` los
  conserva). `GET /xml` y el envío a la DIAN leen de la base mientras los
  bytes sigan ahí; después, de MinIO. Un trigger mantiene el WORM en la
  base: los bytes no cambian, solo se liberan después de subir, y
  `subido_en` no vuelve atrás. Conciliación: `fe_artefactos_pendientes_subir`,
  `fe_artefactos_subida_atrasados` (más de `FE_WORKER_SUBIDA_ATRASO_MIN`,
  10 por defecto) y la alarma `FeSubidaAtrasada`. Otras variables:
  `FE_WORKER_SUBIDA_LOTE` (64), `FE_WORKER_SUBIDA_PARALELO` (8),
  `FE_WORKER_SUBIDA_MS` (500). El lote se recorta a lo que cabe en el lease
  (24 con los valores por defecto).
- Las notas solo pueden referenciar (por `documento_id`) una factura
  **aceptada** por la DIAN y del mismo adquirente; si no, 409
  (`factura_no_aceptada`, `adquirente_distinto`).
- **Rechazados**: `rechazado` es terminal. No se reenvía con el mismo
  número: se emite un documento nuevo con número nuevo (igual que `fe-cli`
  en la Fase 4); el número rechazado queda consumido y auditado.
- `/metrics` escucha en `fe-api-interno:9464`, un alias que solo existe en la
  red backend.
- `GET /v1/documentos/{id}/pdf` y `/attached`: 200 con el artefacto
  (verificado contra su SHA-256 y registrado en `accesos`); mientras la DIAN
  no lo acepte, 409 `representacion_pendiente` (con el estado en `detail`);
  si fue rechazado, 409 `documento_rechazado`. Mismo alcance por emisor (404
  para documentos de otro).
- Clientes de la API: `secrets/fe_api_claves.txt` (`<id> <nit> <sha256 del
  token>`). El token de desarrollo queda en `secrets/fe_api_token_dev.txt`
  (no se monta en ningún contenedor). El emisor y sus rangos se registran
  con `fe_store::Store::registrar_emisor` / `registrar_rango` (rol
  migrador); un CLI de administración queda pendiente.
- En desarrollo `FE_FIRMA=ninguno`: los POST responden 503 hasta configurar
  el firmador (`vault` o `p12`) y `FE_SECRETOS` (`archivos` o `vault`).

```bash
TOKEN="$(cat secrets/fe_api_token_dev.txt)"
curl -s -H "Authorization: Bearer $TOKEN" -H "Idempotency-Key: erp-000123" \
     -H 'Content-Type: application/json' --data @factura.json \
     http://127.0.0.1:8080/v1/facturas
```

## Worker, AttachedDocument, PDF y correo (`fe-worker`, `fe-ubl`, `fe-pdf`)

- Diseño, garantías y ventana residual del correo: documentación de
  `crates/fe-worker/src/procesar.rs`; variables de entorno:
  `crates/fe-worker/src/config.rs`.
- Ninguna transacción abierta mientras se habla con la DIAN, MinIO o el SMTP:
  `firmado → enviado` se confirma **antes** de `SendBillSync`; el resultado se
  registra después con `abrir_trabajo` (fencing del lease). El lease se
  renueva cada tercio mientras el evento se procesa; si el proceso muere, el
  lease vence y otro worker retoma **consultando `GetStatus`**, nunca
  reenviando a ciegas. Timeout, 5xx, "en proceso" o duplicado → `incierto`
  y `consultar_estado` con backoff; solo tras `reenviar_tras` respuestas
  "no encontrado" **seguidas** (racha en `outbox.no_encontrado_seguidos`:
  un error de red no suma, "en proceso" la reinicia) se reenvía, una vez.
- Lease perdido (otro worker lo tomó, o no se pudo renovar durante un lease
  completo): el handler se **cancela** en ese punto, no sigue como zombi.
  El paso a `enviando` del correo se confirma con fencing justo antes del
  SMTP. Un proceso nunca vuelve a reclamar un evento que aún tiene en curso
  (el fencing compara el dueño: `FE_WORKER_ID` debe ser único por proceso).
  Pool de Postgres: al menos `2 × FE_WORKER_CONCURRENCIA + 2` (se valida al
  arrancar). Apagado ordenado: espera `FE_WORKER_GRACIA_SECS`, cancela lo
  que quede y **suelta sus leases**; los pánicos de tareas se registran.
- Eventos fallidos (intentos agotados o error no reintentable: destinatario
  inválido, mensaje mayor que 2 MB aun sin el PDF): log de error, gauge
  `fe_outbox_fallidos{evento}` (leído de la base) y, en
  `GET /v1/documentos/{id}`, `"entrega": "fallida"`. El operador los ve y
  reencola (auditado como `outbox.reencolado`):

  ```bash
  docker compose exec fe-worker /usr/local/bin/servicio fallidos
  docker compose exec -e FE_OPERADOR=ana fe-worker /usr/local/bin/servicio reencolar 123
  ```
- Al aceptarse: PDF y `AttachedDocument` (anexo §6.4, pág. 263-271; firmado
  con el mismo `Signer`, la factura firmada byte a byte en CDATA y el
  `ApplicationResponse`; `cbc:ID` = consecutivo propio `ad…`, AE04b pág.
  264; un `]]>` del contenido se parte entre secciones CDATA), deterministas
  (mismos bytes en cada reintento), al almacén y como artefactos. El almacén
  no sobrescribe: si un intento anterior dejó otro objeto en la llave
  (incluido otro `ApplicationResponse`), se conserva y registra el primero.
  Luego el correo (§9.1, pág. 635-636): asunto
  `NIT;Razón social;Número;Tipo;Nombre comercial[;Línea de negocio]`, un
  único ZIP (`ad….xml` + `ad….pdf`), `Message-ID` fijo por documento. El
  tope de 2 MB se mide sobre el **mensaje MIME completo** (base64
  incluido): si no cabe, el ZIP va sin el PDF (opcional). El correo del
  adquirente se valida al emitir (422) y otra vez antes de enviar. La tabla `entregas` evita reenvíos (`enviando` antes del SMTP,
  `enviado` apenas acepta); la única ventana es entre la aceptación del SMTP
  y ese `UPDATE`: el reintento reenvía con el mismo `Message-ID`.
- Nombres de archivo de la DIAN (§6.5.7-6.5.8) con consecutivo persistido
  por emisor, tipo y año (`consecutivos_archivo`, `archivos_documento`).
- QR (§11.7, pág. 673-676): `NumFac`, `FecFac`, `HorFac`, `NitFac`, `DocAdq`,
  `ValFac`, `ValIva`, `ValOtroIm`, `ValTolFac`, CUFE/CUDE y la URL de
  `sts:QRCode` (habilitación `catalogo-vpfe-hab`, producción `catalogo-vpfe`),
  en todas las páginas, 4,5 cm (módulos de ~0,6 mm). Las celdas de las
  tablas nunca recortan (un monto largo sigue en el renglón siguiente) y la
  leyenda del software sale del XML (`sts:ProviderID`, `sts:SoftwareID`,
  §5.8).
- En el compose de desarrollo `FE_DIAN=ninguno`: el worker no procesa el
  outbox (sin certificado ni salida a internet), solo purga, sube a MinIO
  el XML que emita la API (si hay `FE_S3_*`) y expone
  `/health`/`/metrics` en `fe-worker:9465` (red interna, Prometheus lo
  raspa). `mailpit` recibe los correos en la red interna.

### Salida a internet del worker

La red `backend` es `internal` y `frontend`, que solo sirve para publicar puertos
en 127.0.0.1, no enmascara: en desarrollo ningún contenedor abre conexiones a
internet. Para habilitación y producción, `docker-compose.salida.yml` agrega `fe-salida`
(HAProxy, `deploy/salida/haproxy.cfg`), la única salida del stack:

- Solo reenvía a `vpfe-hab.dian.gov.co:443`, `vpfe.dian.gov.co:443` y al SMTP
  configurado (`FE_SALIDA_SMTP_HOST`, `FE_SALIDA_SMTP_PUERTO`) y, si se define
  `FE_SALIDA_RESPALDO_HOST`, al destino remoto de los respaldos. Rechaza cualquier
  otro nombre TLS y lo que no sea TLS en el puerto de la DIAN.
- No descifra: el worker valida el certificado del destino de extremo a extremo.
- El worker, Alertmanager y el respaldo tienen cada uno su red con `fe-salida`,
  donde esos nombres resuelven a ella; Postgres, MinIO, Vault y la API siguen sin
  salida. El código no cambia, pero hay que configurar el SMTP real en el worker
  (`FE_SMTP_HOST`, `FE_SMTP_PUERTO`, `FE_SMTP_TLS` y credenciales; el compose de
  desarrollo usa mailpit) y en `deploy/alertmanager/alertmanager.yml`.
- Consulta el DNS de `FE_SALIDA_DNS` (1.1.1.1 por defecto).
- Un stack creado antes de este cambio conserva la red `frontend` antigua, con
  salida. Hay que recrearla una vez: `docker compose --profile ui rm -sf fe-api
  grafana mailpit-ui`, `docker network rm facturacion_frontend` y `docker compose up -d --wait`.
- `frontend` sin enmascaramiento no es un cortafuegos: los paquetes salen con la
  dirección interna y es el router quien no les responde. En producción agregue
  una regla en `DOCKER-USER` que descarte lo que salga de esa red.
- Límite: `fe-api` todavía puede hacer consultas DNS externas a través de Docker,
  un canal estrecho que esta medida no cierra.
- Probado el 2026-12-24: los dos servicios de la DIAN y un SMTP responden con
  certificado válido, y otro dominio, otro SNI, HTTP sin TLS y una IP directa
  fallan. No se envió ningún documento.

## RADIAN y buzón de recepción (Fase 6A)

Anexo técnico 1.9 (`docs/dian/caja`): eventos §6.5 pág. 271-305 (Tabla 8
pág. 276; estructura común §6.5.4 pág. 277-286; por evento pág. 291-301;
nota de la `034` pág. 301), reglas LGC §8.5.1 pág. 598-600 y AAD/AAH
pág. 606-612, `SendEventUpdateStatus` §7.13 pág. 348-352, CUDE del evento
§11.5 pág. 670-672 (vector de la pág. 671 en las pruebas de `fe-crypto`).

| Ruta | Uso |
| --- | --- |
| `POST /v1/recepcion` | `AttachedDocument` de un proveedor (XML, o ZIP de §9.2 con un `.xml` y opcionalmente el `.pdf`) |
| `GET /v1/recepcion/{id}` | estado (`recibido`, `validado`, `invalido`), estado RADIAN y eventos |
| `POST /v1/recepcion/{id}/eventos` | `{"tipo": "030"\|"031"\|"032"\|"033", "concepto"?, "persona"?, "nota"?}` |
| `POST /v1/documentos/{id}/eventos-recibidos` | evento XML firmado que el adquirente generó sobre una factura propia |
| `GET /v1/documentos/{id}` | incluye `estado_radian` y `eventos` |

- Todos los `POST` exigen `Idempotency-Key`. El orden (LGC01-LGC14) y los
  plazos (3 días hábiles tras el `032`, calendario de festivos de Colombia
  con Ley Emiliani y Semana Santa; `FE_RADIAN_DIAS_HABILES`,
  `FE_RADIAN_FESTIVOS_EXTRA`) se validan localmente antes de firmar (409
  `orden_radian` con la regla) y en la base (un evento vigente por tipo).
- Buzón: límite de tamaño, ZIP con tope de entradas y de bytes leídos (ZIP
  bomb) y nombres sin rutas (path traversal), XML sin DTD ni entidades,
  firma XAdES de la factura y del contenedor con las anclas
  `FE_RECEPCION_RAICES_ARCHIVO` / `_INTERMEDIOS_ARCHIVO` / `_CRL_ARCHIVO`
  (sin raíces, 503), CUFE consistente entre factura, contenedor y AR, AR con
  `ResponseCode` 02, adquirente = emisor autenticado, mismo ambiente que el
  emisor y campos de terceros dentro de los límites de la base (422, no
  500: `cbc:ID` 1-50, NIT solo dígitos, total dentro de `numeric(20,2)`).
  El certificado que firma la factura debe ser del proveedor, y el de un
  evento recibido, del adquirente: el perfil de las ECD no tiene un campo
  único de NIT y se compara con el atributo `1.3.6.1.4.1.23267.2.3` (NIT
  con DV) y `serialNumber` (2.5.4.5) del sujeto. **El CUFE de un proveedor
  no se puede recalcular** (exige su clave técnica): el worker lo confirma
  con `GetStatus` y compara la factura con la copia de la DIAN
  (`GetXmlByDocumentKey`, §7.14 pág. 353-354: bytes, o CUFE + digest
  firmado del documento); distinta → `invalido` (`xml-distinto`). Solo un
  recibido `validado` admite eventos. La razón social del proveedor va
  cifrada (AES-GCM, como la PII del adquirente).
- Firmas recibidas: la vigencia de la cadena se evalúa en el `SigningTime`
  (un certificado vencido después de firmar no invalida la factura) y la
  revocación con la CRL vigente hoy, contando las revocaciones anteriores o
  iguales al `SigningTime`; un `SigningTime` futuro se rechaza. Las anclas
  y CRL se releen cada `FE_RECEPCION_RECARGA_SECS` (3600) y en cuanto vence
  el `nextUpdate` de una CRL. `FE_RECEPCION_SIN_CRL=1` es solo de
  desarrollo: con él, el buzón responde 503 a los emisores en producción.
- Aceptación tácita: el plazo corre desde el mayor entre el `IssueTime` del
  `032` y su registro local (LGC14, pág. 600: "después de la transmisión");
  un `032` con fecha atrasada no adelanta la `034`.
- Notas sobre facturas aceptadas: una nota crédito o débito que referencia
  una factura con `033` o `034` vigente responde 409
  `factura_aceptada_radian` (LGC15 / LGC16, pág. 600) antes de tomar número.
- Números de evento (`EV<n>`, AAD05 1-50 caracteres) en una sentencia
  autónoma antes de firmar (el número va en el XML y en el CUDE; un hueco
  se admite); el XML del evento se nombra con el consecutivo `ar` del
  emisor por año (§6.5.7, pág. 303-304).
- Worker: `enviar_evento` con la misma disciplina que `enviar_dian`
  (`firmado → enviado` confirmado antes de llamar; duplicado, timeout o 5xx
  → `incierto` y `GetStatus` por CUDE; solo tras `reenviar_tras` "no
  encontrado" seguidos se reenvía) y en orden por documento. La `034` la
  encola un barrido (`FE_WORKER_TACITA_SECS`) cuando vence el plazo tras el
  `032` del adquirente, se firma con el PIN del emisor (`FE_SECRETOS` en el
  worker) y va dirigida a la DIAN (receptor 800197268) con la nota de la
  pág. 301. Una `034` rechazada no se reintenta sola.
- "Evento registrado previamente" (`LGC01`/`LGC20`) tras un envío incierto
  no es un rechazo: el evento queda `incierto` con `LGC01` y se concilia con
  `GetStatus`; si la DIAN no lo conoce tras `reenviar_tras` consultas
  seguidas, el registrado es otro y este queda `rechazado`. **Pendiente de
  habilitación:** el anexo describe `GetStatus` por CUFE o `trackId` (pág.
  339), no por CUDE de evento; la conciliación por CUDE solo está probada
  contra el simulador.
- Alarma de fallidos: `fe_outbox_fallidos{evento}` se publica para todos los
  eventos del outbox (0 incluido). Si `/metrics` no puede leer la base la
  serie desaparece, así que la regla debe ser
  `max(fe_outbox_fallidos) > 0 or absent(fe_outbox_fallidos)`.
  Las reglas están en `deploy/prometheus/alertas.yml` (Fase 6B).
- `FE_WORKER_ID` es ahora un prefijo: siempre se le agrega un sufijo
  aleatorio por proceso.

## Contingencia tipo 03 (Fase 6B)

**Norma.** Res. DIAN 000227 de 2025, art. 1.5.1.5.7.1 (normograma DIAN) y
anexo técnico 1.9, §12 (pág. 679-682), §11.4.1 (pág. 661-663) y reglas
FAI01-FAI06 (pág. 33-34 y 388-389):

- **Falla del facturador** (num. 1.1; anexo §12.1, pág. 679). Es lo único
  que cubre este modo. Mientras dura, se expide factura de talonario o de
  papel (puede generarse con sistemas informáticos). Al superarse, se
  transcribe como **factura tipo 03** con CUDE y el PIN del software. Su
  rango de contingencia no tiene clave técnica (§11.4.1, notas 1 y 2). Se
  transmite con `SendBillSync` dentro de las **48 horas siguientes** a la
  superación del inconveniente (num. 1.1.2). La factura de talonario se
  entrega al adquirente por correo como representación gráfica o en
  físico (art. 1.5.1.5.9.1). Notas crédito, débito y eventos no tienen
  esquema de contingencia: usan su numeración normal y se generan y
  transmiten al superarse el inconveniente (pág. 679). **Fuera del sistema:** la carta
  del representante legal a `contingencia.facturadorvp@dian.gov.co` al
  declarar la contingencia y al superarla.
- **Falla de la DIAN** (num. 1.3; anexo §12.2-12.4, tipo 04). No se usa
  este modo. Se sigue facturando electrónicamente con la numeración normal
  y se transmite cuando el servicio vuelve, dentro de las 48 h contadas
  desde el día siguiente al restablecimiento. Es lo que ya hace el outbox,
  con reintentos y circuit breaker. Solo en ese caso la norma permite
  entregar el XML sin validar (parágrafo 3). El `04` nunca se pide desde el
  ERP (422).
- La Res. 000011 de 2026 (regularización voluntaria `20-REG` con tipo 03)
  rigió solo hasta el 30 de abril de 2026 (art. 1.5.1.5.10.5): no se
  implementa.

**Límite conocido: no cubre fallas del firmador ni de Vault.** La factura
03 se firma al emitirla y su CUDE usa el PIN del software. Si el
certificado, Vault o el PIN no están disponibles, la emisión responde 503
también en contingencia, y hoy no hay forma de transcribir después un
talonario de papel. Sí cubre, por ejemplo, la falta de conexión del
facturador con la DIAN.

**Requisito:** el emisor debe tener un rango de contingencia activo, vigente
y con números libres. Sin él, `POST /v1/contingencia` responde 409
`sin_rango_contingencia`, y la activación automática salta al emisor y lo
registra como error. Con
`FE_CONTINGENCIA_NITS`, toda factura de ese NIT responde el mismo 409 hasta
registrar el rango o quitar el NIT.

**Activación** (una contingencia abierta como máximo por emisor):

| Forma | Cómo |
| --- | --- |
| Manual | `POST /v1/contingencia` `{"motivo":"<código>"}` con `Idempotency-Key`. Exige el permiso `contingencia` (cuarto campo opcional del archivo de claves: `ops 900373076 <sha256> contingencia`). Queda auditado. |
| Configuración | `FE_CONTINGENCIA_NITS=nit,…` en fe-api: la primera factura abre el periodo. El restablecimiento responde 409 mientras el NIT siga en la variable. |
| Automática | `FE_CONTINGENCIA_AUTO_MINUTOS` en fe-worker, **apagada por defecto**. Se activa si el circuito de la DIAN pasa N minutos sin cerrarse. Úsela solo si la causa probable es la conectividad del propio facturador. |
| Restablecer | `POST /v1/contingencia/restablecer`, siempre manual. Empieza a correr el plazo de 48 h. |

`GET /v1/contingencia` devuelve el periodo (con `plazo_hasta`) y los
documentos retenidos, en plazo, por vencer, vencidos y rechazados.

**Durante el periodo:**

- La factura `01` se emite como `03`, con el rango de contingencia
  (`rangos_numeracion.contingencia`), el `AdditionalDocumentReference` de
  la factura de talonario (FAI01-FAI06) y una nota con la leyenda.
- La `02` responde 409.
- Las notas responden 409 `nota_en_contingencia`: no tienen esquema de
  contingencia y se generan al superarse el inconveniente (pág. 679). El
  ERP las reintenta tras el restablecimiento, con la misma llave. Los
  eventos RADIAN, igual (409 `evento_en_contingencia`), y el worker aplaza
  las aceptaciones tácitas.
- Todo `enviar_dian` queda **retenido** (`disponible_en = 'infinity'`).
- El adquirente recibe por correo solo el PDF de la factura de talonario
  (`entregar_contingencia`, ZIP sin XML).

La base impide mezclar rangos: un trigger exige que la factura 03 use el
rango de contingencia y que ese rango solo lo use la 03. Un trigger diferido
exige que toda 03 pertenezca a un periodo, abierto salvo para una nueva
transcripción de una rechazada.

**Al restablecer:** el barrido del worker (`FE_WORKER_CONTINGENCIA_SECS`,
30 s) libera lo retenido con `disponible_en` = instante del
restablecimiento. Esos eventos salen antes que lo emitido después y, entre
ellos, en orden de emisión. Cuando la DIAN acepta, llega la entrega normal
con el `AttachedDocument`.

**Volver a transcribir una 03 rechazada:**
`POST /v1/documentos/{id}/transcripcion`, con `Idempotency-Key` y el mismo
cuerpo de `/v1/facturas`, ya corregido. El `{id}` es el del documento
rechazado.

- La factura de talonario que tiene el adquirente no cambia; se corrige su
  transcripción. Sale un documento nuevo, con el siguiente número del rango
  de contingencia, fecha de hoy y otro CUDE. La fecha tiene que ser la de la
  firma (FAD09e, pág. 384), y un número rechazado no se reutiliza.
- `AdditionalDocumentReference` lleva el número, el CUDE y la fecha de la
  factura de talonario **original** (FAI02-FAI05), aunque haya varios
  rechazos seguidos. El PDF lo dice en una nota.
- Se transmite enseguida, también con el periodo restablecido. Pertenece al
  mismo periodo: el plazo de 48 h **no se reinicia**.
- El talonario no se vuelve a enviar por correo; si su correo seguía
  pendiente al llegar el rechazo, sale igual. La entrega normal llega
  cuando la DIAN acepta.
- Deben coincidir la moneda y el total con los de la rechazada (409
  `transcripcion_distinta`). El adquirente sí se puede corregir, porque un
  dato suyo puede ser la causa del rechazo; el cambio de identificación queda
  en la auditoría.
- Solo una vez por rechazada (409 `ya_transcrita`). Si la nueva también se
  rechaza, se repite sobre esa. Otro documento responde 409
  `no_transcribible`.
- `GET /v1/documentos/{id}` muestra `reemplaza_id` y `reemplazado_por`.
- Necesita un rango de contingencia vigente y con números libres.
- **Por confirmar en habilitación:** el anexo no describe este caso. Que la
  DIAN acepte la referencia a un documento que ella misma rechazó solo está
  probado contra el simulador.

**Métricas y alarmas:**

- Métricas: `fe_contingencia_periodos_abiertos`,
  `fe_contingencia_documentos{estado=retenido|en_plazo|por_vencer|vencido|rechazado}`,
  `fe_contingencia_rechazos_total` (no baja al corregirlos) y
  `fe_contingencia_proximo_limite_segundos`.
- Una 03 rechazada sin volver a transcribir también cuenta en el plazo.
- `FE_CONTINGENCIA_AVISO_HORAS` (12) define desde cuándo un documento
  cuenta como "por vencer".
- Si hay vencidos, el worker escribe un log de error en cada barrido.
- Una 03 rechazada por la DIAN dispara `FeContingenciaRechazada` hasta que se
  vuelve a transcribir (ver abajo).
- Alertmanager envía los avisos; en desarrollo, a mailpit (ver
  [runbook](docs/runbook.md)).
- Las reglas de alerta están en `deploy/prometheus/alertas.yml`.

## Rendimiento (Fase 6B)

- Benchmarks con percentiles (`crates/fe-ubl/benches/metas.rs`) e informe
  de criterion: `scripts/ci-local.sh bench`. Con `--check`, el paso falla
  si el p99 supera la meta menos `FE_BENCH_MARGEN` (20 % por defecto, para
  que una regresión se vea antes de romper la meta y como colchón contra el
  ruido).
- Prueba de carga con k6: `scripts/ci-local.sh carga`, que corre
  `deploy/carga/carga.sh`. Usa un proyecto aislado `fe-carga`, sin puertos
  ni volúmenes, con imágenes `FEATURES=carga` (PKI de prueba y simulador
  DIAN en proceso; nunca a producción). Los resultados quedan en
  `resultados-k6/`, que está en `.gitignore`.

**Resultados medidos** (2026-12-24; factura de 1 línea; salvo donde se
indica, todo el proyecto `fe-carga`, k6 incluido, confinado a **3 de los 6
núcleos** con `FE_CARGA_CPUSET=0-2`, con el stack de desarrollo encendido). Las métricas
`fe_api_emision_bloqueo_segundos` y `fe_api_emision_fase_segundos{fase}`
miden el tiempo con el rango bloqueado.

| Escenario | Tasa | p95 | p99 | Errores | Rango bloqueado (media) |
| --- | --- | --- | --- | --- | --- |
| 4 emisores, solo API, 3 min | 200/s | 16,3 ms | **27,5 ms** | 0 % | 5,4 ms |
| 8 emisores, solo API, 3 min (antes del mínimo del pool y de `mimalloc`) | 200/s | 17,3 ms | **27,5 ms** | 0 % | 5,9 ms |
| 1 emisor, solo API, 60 s | 150/s | 399 ms | 565 ms | 0 % | 5,3 ms |
| 1 emisor, solo API, 60 s | 200/s | 2,3 s | 2,4 s | 18 % | 5,3 ms (techo ≈ 160/s) |
| 4 emisores, API + worker, 30 s (antes de corregir los planes) | 60/s | 34,0 ms | 46,6 ms | 0 % | 10,3 ms |
| 4 emisores, API + worker, 60 s (3 núcleos saturados, antes de corregir los planes) | 200/s | 2,3 s | 2,5 s | 20 % | 20,8 ms |
| 4 emisores, API + worker, 2 min, **6 núcleos** | 200/s | 39,9 ms | 138 ms | 0 % | 8,5 ms |
| 8 emisores, API + worker, 60 s, **6 núcleos** | 200/s | 27,9 ms | 55,5 ms | 0 % | 8,0 ms |

**La meta (p99 < 30 ms a 200/s) se toma como total de la API entre
emisores** y se cumple en la recepción con 4 y con 8, con poco margen en 3
núcleos y **sin el worker**. Con el worker activo **no se cumple** a 200/s, ni
con los 6 núcleos. Con 6 núcleos no hubo errores, pero el
worker, con 1 CPU, no siguió el ritmo: quedaron unos 19 000 eventos en cola
tras 2 minutos. Las sentencias lentas que quedan son
casi todas esperas por la fila del adquirente (mismo emisor, en fila).

**Planes guardados con la tabla vacía (corregido):** en una base nueva el
worker preparaba sus consultas por `id` cuando las tablas estaban vacías, y
Postgres guardaba un índice secundario en lugar de la llave primaria: cada
operación recorría todos los pendientes del outbox o todas las facturas del
emisor, hasta que cambiaba el plan. Las consultas por `id` ya no pueden usar esos
índices (ver `crates/fe-store/src/outbox.rs`). La migración
`20261224000002_planes_por_id` hace lo mismo en los triggers de contingencia
y RADIAN, y agrega el índice que le faltaba a `GET /v1/documentos/{id}`, que
recorría todo el outbox. Las mediciones son anteriores a esa migración. Con 6 núcleos, el p99 bajó de
1,1 s a 138 ms con 4 emisores, y de 92 ms a entre 38 y 56 ms con 8 (dos
corridas; la tabla muestra la peor).

Un solo emisor no llega a 200/s: sus emisiones se serializan por el rango
(`SELECT … FOR UPDATE` hasta el `COMMIT`) y por la cabeza de su auditoría
encadenada. La auditoría se deja en el camino crítico por decisión de
diseño.

Qué se cambió y qué se encontró:

- **MinIO fuera del bloqueo:** el XML se guarda en la base en la misma
  transacción y el worker lo sube después.
- **Cola del p99:** las esperas de más de 50 ms llegan en ráfagas de 1 a 2
  segundos, al subir de golpe la tasa y durante la pasada de autovacuum.
  Se ven en el `INSERT` del adquirente porque ahí esperan las emisiones del
  mismo emisor (la prueba usa siempre el mismo comprador).
  `FE_PG_POOL_MIN` mantiene conexiones abiertas y reduce el p99.9 (de unos
  130 a 69 ms), pero no elimina la ráfaga inicial.
- **Worker:** su límite era la CPU, y más de la mitad se perdía en el
  asignador de memoria de musl, que serializa los hilos. Con `mimalloc` y 1
  CPU, la misma cola de 1 877 facturas se vacía en 10 s y no en 177 s: unas
  40 facturas/s, con envío, PDF, `AttachedDocument` y correo. Antes eran
  unas 9/s. Incluye el costo del simulador DIAN, que corre en el mismo
  proceso.
- Con carga sostenida por encima de esa tasa el outbox crece: hay que dar
  más CPU al worker o correr varias réplicas.

Valores usados: fe-api `FE_PG_POOL_MAX=24`, `FE_PG_POOL_MIN=18` y
`FE_API_EMISIONES_MAX=16`; fe-worker `FE_WORKER_CONCURRENCIA=8`.

**Uso de CPU en el equipo de desarrollo.** Los topes son:

- `FE_CI_CPUS` (la mitad de los núcleos): contenedores de
  `scripts/ci-local.sh`.
- `FE_BUILD_JOBS` (3): trabajos de cargo en `docker compose build`. Compose
  construye las dos imágenes a la vez; `COMPOSE_PARALLEL_LIMIT=1` las pone
  en fila.
- `FE_CARGA_CPUSET=0-2`: confina la prueba de carga a esos núcleos.

## Respaldo, restauración y avisos (Fase 7)

Procedimientos y qué hacer ante cada aviso: [docs/runbook.md](docs/runbook.md).

- `fe-respaldo` (`deploy/respaldo`) respalda cada hora, cifrados con `rclone
  crypt`, la base (`pg_dump`) y los objetos nuevos de MinIO. Usa cuentas de
  solo lectura: el rol `fe_respaldo` y el usuario `fe-respaldo` de MinIO.
  Primero va la base y después los objetos, que no cambian: así todo lo que
  cita la base está en el respaldo.
- `fe-restaurar` (perfil `restaurar`, solo a mano) restaura en una base vacía,
  verifica cada objeto contra su SHA-256 y lista las facturas que están en el
  almacén pero no en la base, es decir, emitidas después del respaldo. Con
  `avanzar` se adelanta el consecutivo para no repetir números ante la DIAN.
- `fe-worker auditoria` recalcula la cadena de auditoría de todos los emisores.
- `scripts/probar-restauracion.sh` lo prueba todo en un stack aislado: pierde
  Postgres, luego MinIO y luego ambos, y exige que cada tabla quede idéntica.
- Alertmanager avisa por correo de las reglas de `deploy/prometheus/alertas.yml`,
  que ahora cubren también respaldos atrasados y servicios caídos.
- `docker-compose.wal.yml` (opcional, para producción) archiva el WAL cifrado cada
  30 s con una copia base diaria (`deploy/wal`): la pérdida posible baja de una
  hora a segundos y se puede volver a una hora exacta. `scripts/probar-wal.sh` lo
  comprueba en ~2 min matando Postgres mientras escribe.
- **Límites:** en desarrollo el respaldo queda en la misma máquina; sin el archivo
  de WAL se puede perder hasta una hora de registros; y las facturas
  emitidas después del respaldo se detectan, pero no se vuelven a registrar.

## Producción en una máquina (Fase 7)

`docker-compose.produccion.yml` convierte el stack en uno de producción para una
VPS. La guía es [docs/despliegue-vps.md](docs/despliegue-vps.md).

- **Entrada:** nginx con HTTPS automático (Let's Encrypt), único servicio con puertos públicos; solo
  deja pasar `/v1/*` y `/health` y no alcanza la base, MinIO ni Vault.
- **TLS interno verificado** hacia Postgres (sin TLS se rechaza), MinIO y Vault, con
  una CA propia.
- **Vault** en disco (raft) y sellado al arrancar. Cada servicio entra con su
  AppRole, que solo puede firmar y leer secretos; un agente renueva el token y el
  firmador lo relee en cada firma. Hay auditoría y copia diaria cifrada.
- **WORM** en `COMPLIANCE` por 10 años y avisos por el SMTP real.
- Proyecto `facturacion-prod` con secretos y volúmenes propios.
- `docker-compose.produccion-local.yml` lo ensaya en su equipo sin internet, y
  `scripts/probar-produccion.sh` lo prueba de punta a punta: emite una factura por
  HTTPS firmada en Vault, reinicia Vault, comprueba el aviso y lo recupera de su copia.

## SBOM y firma de imágenes (Fase 7)

- `scripts/sbom.sh` (paso `sbom` del CI) genera la lista de componentes de cada
  imagen en SPDX y CycloneDX, en `sbom/` (ignorado por git). Los binarios se
  compilan con `cargo auditable`, que guarda dentro la lista de crates: sin eso,
  ni el SBOM ni Trivy verían las dependencias de Rust.
- `.github/workflows/publicar.yml` construye, analiza, publica en `ghcr.io`,
  firma con `cosign` y adjunta el SBOM. **Solo arranca a mano y no se ha
  ejecutado nunca.** Firma sin llave, con la identidad de GitHub: no hay llave
  que guardar, pero el nombre del repositorio y del workflow queda en un registro
  público (Rekor). Si eso no se acepta, hay que firmar con una llave en Vault o
  KMS.
- Verificar antes de desplegar, siempre por digest:

```bash
cosign verify ghcr.io/DUEÑO/facturacion/fe-api@sha256:DIGEST --certificate-identity https://github.com/DUEÑO/facturacion/.github/workflows/publicar.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Pruebas de seguridad (Fase 7)

`scripts/probar-seguridad.sh` ataca el stack de desarrollo desde fuera, en
segundos y sin cambiar datos: credenciales ausentes o alteradas en todas las
rutas, inyección, recorrido de rutas, JSON hostil, *request smuggling*,
conexiones lentas, fuerza bruta, cabeceras, puertos publicados, salida a internet
y endurecimiento de cada contenedor. La separación entre emisores
(`crates/fe-api/tests/api.rs`) y el rechazo de DTD y entidades XML
(`crates/fe-ubl/src/leer.rs`, `crates/fe-ubl/tests/firma.rs`,
`crates/fe-worker/tests/radian.rs`) se prueban en Rust. No reemplaza un pentest de un tercero.

Todos los contenedores corren sin root (salvo `minio-permisos`, de un solo uso y
sin red), con el sistema de archivos de solo lectura, sin capacidades, con tope
de memoria y de procesos, y las imágenes de terceros van fijadas por digest.

## CI

- GitHub Actions: `.github/workflows/ci.yml` (fmt, clippy `-D warnings`, test,
  punta a punta del worker con Postgres efímero, XSD de la DIAN, firma con
  `xmlsec1` (incluido el `AttachedDocument`), PDF con `pdftotext` y
  `zbarimg`, `fe-cli test-set --simulado`, `cargo audit`, `cargo deny`, gitleaks sobre la historia git, control de
  archivos prohibidos versionados, `docker compose config`, build, Trivy
  `HIGH,CRITICAL` (imágenes de la app y de herramientas XML/PDF) y prueba de humo con `docker compose up --wait`). Acciones
  fijadas por SHA de commit e imágenes por digest.
- Local, sin toolchain en el host:

```bash
scripts/ci-local.sh                 # fmt clippy test postgres xsd firma pdf test-set-simulado audit deny catalogos gitleaks compose trivy sbom
scripts/ci-local.sh clippy test     # solo algunos pasos
scripts/ci-local.sh bench --check   # opcional: metas de rendimiento (no está en el CI por defecto)
scripts/ci-local.sh restauracion    # opcional: respaldo y restauración (compila las imágenes de prueba)
scripts/ci-local.sh carga           # opcional: k6 a 200 req/s (no está en el CI por defecto)
```

`ci-local.sh` construye una vez la imagen `fe-ci-tools:1.100.1`
(`deploy/ci/Dockerfile`: Rust 1.100.1 + rustfmt, clippy, cargo-audit,
cargo-deny) y usa los volúmenes `facturacion-cargo-home` y
`facturacion-target` (montado en `/target`, fuera del proyecto) para no
recompilar. Corre como el usuario del host. Los pasos `trivy` y `sbom` necesitan las
imágenes construidas (`docker compose build`), y `trivy` analiza también la imagen de
herramientas XML/PDF; Trivy guarda su base de datos en el
volumen `facturacion-trivy-cache`. El escaneo gitleaks local (`dir`) usa
`deploy/ci/gitleaks-dir.toml`, que ignora `secrets/` y `target/`; el CI usa
`.gitleaks.toml` sin esa excepción. Los pasos `xsd`, `firma` y `pdf`
construyen una vez `fe-xml-tools:2.13.9-xmlsec1.3.11-poppler25.12.0-zbar0.23.93-im7.1.2.38-bb1.38.0r13`
(`deploy/ci/xml.Dockerfile`: alpine 3.25.1 fijado por digest +
`libxml2-utils`, `xmlsec`, `poppler-utils`, `zbar` e `imagemagick` con
versión fijada) y
corren xmllint, xmlsec1, pdftotext y zbarimg sin red (`--network none`). El
paso `firma` también firma un `AttachedDocument` por muestra, lo verifica
con xmlsec1 y el XSD y compara su CDATA con la factura firmada; el paso
`pdf` lee el QR de cada página con zbarimg y busca los textos mínimos con
pdftotext (`scripts/verificar-pdf.sh`). El paso
`test-set-simulado` compila `fe-cli` con el simulador y lo corre en esa misma
imagen sin red: el set completo (6 facturas, 2 NC, 2 ND) pasa el checklist
(incluido xmllint) y queda aceptado por el simulador. El paso `postgres`
levanta un `postgres:17.12-alpine3.25` efímero (`--rm`, datos en tmpfs,
contraseña aleatoria en un archivo temporal, red propia) y corre las pruebas
de integración de `fe-store`, `fe-api` y `fe-worker` (punta a punta: API,
worker, simulador DIAN y un SMTP con TLS en proceso; rechazo, incierto,
SMTP caído, reinicios a mitad de proceso, dos workers en paralelo y logs
sin PII) con `FE_PG_PRUEBAS_EXIGIR=1`; al
terminar borra el contenedor, la red y el archivo. En GitHub Actions es un
`services: postgres` del job `rust`.

## Pendientes conocidos

- Flujo completo en habilitación desde la API: espera los datos del usuario
  (certificado, SoftwareID/PIN, TestSetId, CA de la DIAN, SMTP real).
- Correo: ventana "al menos una vez" entre la aceptación del SMTP y el
  registro (`Message-ID` fijo); eventos de recepción del adquirente (§9.2)
  y envío por otros medios (§9.3) no implementados.
- CLI de administración de emisores, rangos y reintento manual de eventos
  `fallidos` del outbox.
- Rotación de la llave de PII (`clave_version` ya existe; ver
  `crates/fe-store/src/pii.rs`) y conciliación de objetos huérfanos en MinIO
  (subida hecha y `COMMIT` fallido).
- Anclaje externo de la cabeza de la auditoría (publicar
  `(emisor, secuencia, hash)` fuera de la base).
- Límite de tasa en memoria por réplica (con varias réplicas: Redis o el
  balanceador). JWT/mTLS si un ERP lo exige.
- Elegir el proveedor del respaldo remoto (`docs/despliegue-vps.md`, punto 5).
- Exportar OTLP desde `fe-api`/`fe-worker`.
- Primera publicación firmada de imágenes (decidir registro público de firmas).
- Envío real a habilitación (necesita los datos del usuario, ver
  `docs/habilitacion.md`): confirmar endpoint y WSDL del catálogo de
  participantes, anclas TLS de la DIAN, si el servicio exige TLS mutuo
  (anexo pág. 323; opcional `tls_mutuo` implementado con `.p12`, con Vault
  Transit solo diseño) y si el `wsu:Timestamp` debe ir firmado.
- Descarga de CRL/OCSP de las ECD; schematron de la DIAN (Saxon-HE).
- RADIAN: confirmar en habilitación que `GetStatus` responde por CUFE de
  facturas de otro emisor (validación del buzón) y por CUDE de eventos;
  verificar la firma del `ApplicationResponse` de la DIAN dentro del
  `AttachedDocument` recibido (hoy: estructura, código 02 y CUFE, más
  `GetStatus`); `GetStatusEvent` (§7.17) no implementado; eventos 035 en
  adelante (endoso, aval, mandato…, anexo RADIAN aparte) fuera del alcance;
  ingesta automática de eventos del adquirente (hoy por
  `POST /v1/documentos/{id}/eventos-recibidos`); los números `EV…` que
  queden sin usar si la `034` se descarta no se reutilizan.

## Trámites del usuario (Fase 0, fuera del código)

Estos pasos los hace la empresa; ningún valor resultante se escribe en el
repositorio:

1. Registrarse en el portal de habilitación de la DIAN (catálogo de
   participantes / facturación electrónica) y elegir **«Software propio»**.
2. Obtener **SoftwareID**, **PIN del software** y **TestSetId** del set de
   pruebas. El PIN y la clave técnica irán a Vault, nunca a archivos ni
   variables de entorno de la imagen.
3. Comprar el **certificado de firma digital** en una entidad acreditada por
   la **ONAC** (.p12). Irá a HSM/KMS/Vault o, en desarrollo, como secreto
   cifrado montado solo para `fe-worker`.
4. Descargar de la DIAN el **Anexo técnico 1.9**, los **XSD** UBL 2.1 con
   extensiones DIAN, la **política de firma** v2 y los **XML de ejemplo**
   (vectores de CUFE/CUDE para las pruebas de las fases 1 y 2).
