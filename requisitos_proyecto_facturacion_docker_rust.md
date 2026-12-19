# Plan facturación electrónica DIAN en Rust y Docker

18 dic 2026 · @GrupoImagina

## Resumen y marco legal

El software propio debe cumplir el Anexo Técnico de Factura Electrónica de Venta versión 1.9 y superar el set de pruebas en el ambiente de habilitación de la DIAN. Este plan construye ese software en Rust, empaquetado en Docker, con controles de seguridad y metas de rendimiento medibles.

**Normas que rigen hoy (dic. 2026)**

| Norma | Qué fija | Nota |
| --- | --- | --- |
| [Resolución DIAN 000227 de 2025](https://www.cancilleria.gov.co/normograma/compilacion/docs/resolucion_dian_0227_2025.htm) (Resolución Única) | Compila todo el sistema de facturación: Título 5, Cap. 1 facturación, Cap. 2 documento soporte, Cap. 3 nómina, Cap. 4 RADIAN | Vigente desde el 25 sep. 2025 |
| [Resolución 000165 de 2023](https://normograma.dian.gov.co/dian/compilacion/docs/resolucion%5Fdian%5F0165%5F2023.htm) | Adoptó el Anexo Técnico FEV 1.9 y el Anexo de Documento Equivalente 1.0 | Hoy compilada en la 000227 |
| [Oficio DIAN 1531 de 2024](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_1531_2024.htm) | Anexo 1.9 obligatorio desde el 1 may. 2024 | Base técnica de este plan |
| [Resolución 000011 de 2026](https://normograma.dian.gov.co/dian/compilacion/docs/resolucion_dian_0011_2026.htm) | Regla transitoria: CustomizationID 20-REG con factura tipo 03 | Solo si aplica regularización voluntaria |
| [Concepto DIAN 13246 de 2025](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_13246_2025.htm) y [15968 de 2025](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_15968_2025.htm) | Software propio = lo desarrolla el mismo facturador. La DIAN controla NIT, ID de software y trazabilidad del CUFE | Define el modo de operación |

**Alcance del plan:** factura electrónica de venta (tipos 01, 02, 03), notas crédito y débito, AttachedDocument para el adquirente, eventos RADIAN. Documento soporte, nómina y documento equivalente POS se dejan como módulos opcionales; cada uno tiene su propio anexo y su propio set de pruebas.

> Antes de codificar, descargue de la [Caja de herramientas DIAN](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/preparate-pasos-para-ser-facturador-electronico/) el anexo 1.9 vigente, sus XSD UBL 2.1, la política de firma y los ejemplos XML. Revise la fecha de la última actualización del anexo; la DIAN publica ajustes de reglas de validación sin cambiar el número de versión.

## Requisitos DIAN: registro, habilitación y set de pruebas

Para quedar en estado HABILITADO con software propio hay que registrarse, asociar el software al NIT y aprobar el set de pruebas en el ambiente de habilitación. Durante la habilitación la DIAN pide el ID de software y lo amarra al NIT del facturador ([Concepto 15968 de 2025](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_15968_2025.htm)).

**Requisitos previos**

- RUT actualizado, con correo de la persona natural, la jurídica y el representante legal ([DIAN](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/requerimientos-para-ser-facturador-electronico/)). El token de acceso llega a ese correo.
- Certificado de firma digital de una entidad de certificación acreditada por ONAC, a nombre de la empresa (formato .p12/.pfx).
- Responsabilidad 52 (facturador electrónico) en el RUT al terminar la habilitación.
- Resolución de numeración (prefijo, rango, clave técnica) para producción. En habilitación la DIAN asigna rangos de prueba.

**Pasos en el portal**

1. Entrar al portal de habilitación ([catalogo-vpfe-hab.dian.gov.co](https://catalogo-vpfe-hab.dian.gov.co/User/Login)) con el token.
2. Menú Participantes → Facturador → Configurar modos de operación → elegir **Software propio**.
3. Registrar el software: nombre, PIN (lo define usted) y URL del servicio. El portal devuelve el **SoftwareID** y el **TestSetId**.
4. Consultar los rangos de prueba (prefijo SETP, rango, clave técnica de prueba) con `GetNumberingRange` o en el portal.
5. Enviar el set de pruebas con `SendTestSetAsync` y seguir el avance en el portal.
6. Con el set aceptado: estado HABILITADO, elegir fecha de inicio en producción y asociar la numeración real.

**Contenido del set de pruebas**

La página de la DIAN lista para proveedor tecnológico y software propio [6 facturas, 2 notas débito y 2 notas crédito](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/proceso-de-registro-y-habilitacion-como-facturador-electronico/); para el facturador gratuito pide 2 facturas, 1 nota débito y 1 nota crédito. La cantidad exacta y el mínimo de aceptados salen en «Detalles del set de pruebas» del portal; tome ese número como el oficial.

- Cada documento debe tener validación sin errores (estado 00). Las notificaciones no bloquean, pero conviene llevarlas a cero.
- Las notas deben referenciar facturas del mismo set (CUFE real en `BillingReference`).
- Si se rechaza un documento, se corrige y se reenvía con otro número del rango; el set se completa al llegar a la cuota de aceptados.

**Lo que valida la DIAN en el software propio:** correspondencia NIT ↔ SoftwareID ↔ CUFE, cumplimiento de las reglas del anexo y la capacidad de generar, transmitir, validar, expedir y recibir documentos ([INCP sobre Concepto 13246](https://incp.org.co/publicaciones/2025/09/dian-preciso-requisitos-para-la-habilitacion-de-los-sistemas-de-facturacion-electronica/)).

## Requisitos técnicos del Anexo 1.9

El núcleo son seis piezas: XML UBL 2.1 con extensiones DIAN, CUFE/CUDE, firma XAdES-EPES, envío SOAP con WS-Security, QR y AttachedDocument. Los valores de esta tabla salen del anexo 1.9; confirme cada uno contra el PDF y los XSD de la Caja de herramientas antes de codificar.

| Pieza | Requisito | Detalle de implementación |
| --- | --- | --- |
| Formato | UBL 2.1 + `ext:UBLExtensions` con `sts:DianExtensions` | Validar contra los XSD oficiales. `InvoiceTypeCode` 01 venta, 02 exportación, 03 contingencia. `CustomizationID` = tipo de operación (10 estándar, etc.). `ProfileExecutionID` 1 producción, 2 pruebas |
| CUFE (facturas) | SHA-384 en hex minúscula | `NumFac + FecFac + HorFac + ValFac + 01 + ValIVA + 04 + ValINC + 03 + ValICA + ValTot + NitOFE + NumAdq + ClaveTécnica + TipoAmbiente`. Montos con 2 decimales y punto. Hora con zona `-05:00` |
| CUDE (notas, eventos) | SHA-384 | Misma idea, pero con el **PIN del software** en lugar de la clave técnica |
| SoftwareSecurityCode | SHA-384 | `SoftwareID + PIN + NúmeroDocumento` |
| Firma | XAdES-EPES envuelta (enveloped) | Política de firma DIAN v2 con su hash. C14N, RSA-SHA256 o superior. Tres referencias: documento, KeyInfo, SignedProperties. `SigningTime`, `SigningCertificate`, `SignerRole`. Va en el segundo `UBLExtension` |
| Transporte | SOAP 1.2 + WS-Security | `wsse:BinarySecurityToken` X.509, `wsu:Timestamp`, firma sobre `wsa:To`. Habilitación: `vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc`. Producción: `vpfe.dian.gov.co/...` |
| Métodos | `SendTestSetAsync`, `SendBillSync`, `SendBillAsync`, `GetStatus`, `GetStatusZip`, `GetNumberingRange`, `GetXmlByDocumentKey`, `SendEventUpdateStatus` | XML dentro de un ZIP en Base64. Nombres de archivo según la convención del anexo (prefijo, NIT a 10 dígitos, año, consecutivo hex) |
| QR | URL de consulta con el CUFE | `catalogo-vpfe.dian.gov.co/document/searchqr?documentkey=<CUFE>` (en pruebas, `catalogo-vpfe-hab`). Va en `sts:QRCode` y en la representación gráfica |
| Entrega | `AttachedDocument` | Contenedor firmado con la factura y el `ApplicationResponse` de validación DIAN. Se envía al adquirente con el PDF, en ZIP |
| RADIAN | `ApplicationResponse` | Eventos 030 acuse, 031 reclamo, 032 recibo del bien, 033 aceptación expresa, 034 aceptación tácita. El software debe emitirlos y recibirlos |
| Contingencia | Tipo 03 | Si falla el facturador, emitir en contingencia y transmitir cuando se restablezca, en el plazo que fija la Res. 000227 |

**Reglas que más tumban el set:**

- Totales que no cuadran: `LineExtensionAmount`, `TaxExclusiveAmount`, `TaxInclusiveAmount`, `PayableAmount` y la suma de impuestos por línea.
- Redondeo distinto entre el cálculo del CUFE y el XML. Use decimal exacto, nunca `f64`.
- `IssueDate`/`IssueTime` fuera de la ventana permitida o sin zona horaria.
- Número de documento fuera del rango autorizado o prefijo errado.
- Datos del adquirente incompletos: tipo de documento, DV del NIT, régimen, responsabilidades fiscales (R-99-PN, O-13, etc.).
- Firma inválida por canonicalización o por tocar el XML después de firmar.

## Arquitectura en Rust y Docker

Un monolito modular en Rust (un workspace Cargo, varios crates) con un binario API y un binario worker. Es más simple de auditar que microservicios y rinde igual: el cuello de botella es la DIAN, no la CPU.

*Diagram: Cada factura se valida, se firma y se envía; la llave no sale del HSM (arquitectura · 9 componentes, 1 frontera de llave)*

El ERP manda JSON; el núcleo calcula y genera el XML; el firmador pide la operación de firma al HSM o Vault sin ver la llave; el worker envía a la DIAN y guarda el resultado inmutable.

**Crates del workspace**

| Crate | Función | Librerías clave |
| --- | --- | --- |
| `fe-domain` | Tipos: factura, nota, tercero, impuestos. Totales y redondeo | `rust_decimal`, `time`, `serde` |
| `fe-ubl` | Genera y lee UBL 2.1. Valida contra XSD | `quick-xml` (escritura en streaming), `libxml` o `xmllint` en CI para XSD |
| `fe-crypto` | CUFE/CUDE SHA-384, C14N, XAdES-EPES, WS-Security | `sha2`, `ring`/`aws-lc-rs`, `x509-cert`, `cryptoki` (PKCS#11) |
| `fe-dian` | Cliente SOAP, ZIP, Base64, reintentos | `reqwest` + `rustls`, `zip`, `base64`, `backoff` |
| `fe-store` | Repositorio, outbox, auditoría | `sqlx` (PostgreSQL, consultas verificadas en compilación) |
| `fe-api` | HTTP de entrada | `axum`, `tower` (timeouts, límites, rate limit), `tower-http` |
| `fe-worker` | Cola de envíos, consulta de estado, entrega al adquirente | `tokio`, `lettre` (correo), `object_store` (S3/MinIO) |
| `fe-pdf` | Representación gráfica con QR | `typst` o `printpdf`, `qrcode` |

**Contenedores (docker compose en desarrollo, Kubernetes o compose endurecido en producción)**

- `fe-api` y `fe-worker`: imagen multi-etapa, compilación con `cargo-chef`, binario estático musl, imagen final `gcr.io/distroless/static` o `scratch`, usuario no root.
- `postgres:17` con TLS y volúmenes cifrados.
- `minio` con Object Lock (WORM) para XML, ZIP, AttachedDocument y PDF.
- `vault` (Transit o PKI) o un HSM/KMS en la nube para la llave de firma.
- `otel-collector` + Prometheus + Grafana + Loki para métricas, trazas y logs.

**Flujo de un documento:** recibir → validar esquema de entrada → asignar consecutivo en transacción → calcular totales y CUFE → generar XML → firmar → guardar en outbox → worker envía (`SendBillSync`) → guardar `ApplicationResponse` → armar AttachedDocument + PDF → enviar al adquirente → procesar eventos RADIAN.

## Seguridad de la información

Los dos activos críticos son la llave privada del certificado de firma y la integridad de las facturas emitidas. Quien roba la llave puede facturar a nombre de la empresa; quien altera un XML rompe su validez fiscal. Todo control de esta sección protege uno de los dos.

**Llave y secretos**

- La llave del .p12 vive en HSM, KMS o Vault Transit. El firmador envía el digest y recibe la firma; la llave nunca se carga en memoria del contenedor.
- Si no hay HSM al inicio: .p12 cifrado montado como secreto de Docker/Kubernetes, solo legible por `fe-worker`, contraseña desde Vault, memoria borrada con `zeroize` y `secrecy`.
- Clave técnica, PIN del software y credenciales de BD en Vault, con rotación. Nada de secretos en variables de entorno de la imagen ni en el repositorio (`gitleaks` en CI).
- Alerta 60 y 30 días antes de que venza el certificado.

**Integridad y trazabilidad**

- XML firmado y respuesta DIAN guardados en almacén WORM (Object Lock, modo compliance) con su SHA-256. Retención mínima: el plazo de conservación fiscal (5 años, ver Res. 000227); recomendado 10.
- Tabla de auditoría solo-inserción, encadenada con hash (cada fila guarda el hash de la anterior).
- Consecutivos asignados dentro de una transacción `SERIALIZABLE` o con `SELECT … FOR UPDATE`: cero huecos y cero duplicados.
- Idempotencia: cada solicitud del ERP trae una llave de idempotencia; reenviar no crea otra factura.

**Red y acceso**

- TLS 1.3 con `rustls` en todo. mTLS entre ERP y API. Fijar la CA de la DIAN en el cliente SOAP.
- Autenticación de clientes con mTLS u OAuth2 (JWT con firma asimétrica, vida corta). Autorización por NIT emisor y rol.
- Red Docker interna: solo `fe-api` expone puerto. Salida a internet solo hacia `*.dian.gov.co` y el servidor de correo (egress allowlist).
- Rate limit y tamaño máximo de petición en `tower`.

**Contenedor y cadena de suministro**

- Imagen distroless o scratch, usuario no root, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, perfil seccomp por defecto.
- `cargo audit` y `cargo deny` en cada build; `Trivy` o `Grype` sobre la imagen; SBOM con `syft`; imagen firmada con `cosign`.
- `#![forbid(unsafe_code)]` en todos los crates propios. `clippy -D warnings`.
- Parser XML sin entidades externas (XXE): `quick-xml` no resuelve DTD; nunca habilitar resolución de entidades en `libxml`.

**Datos personales (Ley 1581 de 2012)**

- Cifrado en reposo (volúmenes y columnas sensibles: correo, teléfono, dirección).
- Logs sin datos personales ni XML completos: solo CUFE, NIT emisor, estado y código de error.
- Política de tratamiento de datos y registro de accesos a facturas.

**Pruebas de seguridad:** fuzzing del parser de entrada (`cargo-fuzz`), pruebas de firma con certificados vencidos y revocados, pentest antes de producción, revisión de dependencias cada mes.

## Rendimiento

La meta es que el software nunca sea el cuello de botella: generar y firmar una factura debe tomar milisegundos, y la espera real queda en la respuesta de la DIAN. Las metas de la tabla son propuestas de este plan; se ajustan con la prueba de carga de la fase 6.

| Métrica | Meta propuesta | Cómo se mide |
| --- | --- | --- |
| Generar XML + CUFE (sin firma) | p99 < 5 ms | Benchmark `criterion` con factura de 50 líneas |
| Firma XAdES con llave local | p99 < 10 ms | `criterion`; con HSM remoto, medir aparte |
| API: recibir y encolar | p99 < 30 ms | `k6` a 200 solicitudes/s |
| Documentos en cola sin enviar | < 1 min de atraso | Métrica Prometheus de antigüedad del outbox |
| Memoria por contenedor | < 128 MB en reposo | `docker stats` |

**Técnicas**

- Runtime `tokio` multihilo; nada bloqueante en el runtime. La firma con HSM y el ZIP van en `spawn_blocking` o en un pool propio.
- XML escrito en streaming con `quick-xml` sobre un `Vec<u8>` reservado de antemano; nada de DOM para generar.
- Canonicalizar solo lo que se firma, una sola vez.
- Pool de conexiones HTTP/1.1 keep-alive hacia la DIAN y pool `sqlx` acotado.
- Concurrencia hacia la DIAN limitada con un semáforo configurable; reintentos con backoff exponencial y jitter, y circuit breaker ante errores 5xx o timeouts.
- `SendBillSync` para el flujo normal; `SendBillAsync` + `GetStatusZip` para lotes grandes.
- Outbox en PostgreSQL con `SELECT … FOR UPDATE SKIP LOCKED`: varios workers sin duplicar envíos y sin broker extra. Si el volumen crece, pasar a NATS JetStream.
- Compilación `release` con `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`; asignador `mimalloc` si el perfil lo justifica.
- PDF generado fuera del camino crítico: la factura se valida primero, el PDF después.

**Observabilidad:** trazas OpenTelemetry por documento (CUFE como atributo), histogramas de latencia por etapa, contador de rechazos DIAN por código de regla.

## Plan paso a paso

Ocho fases en orden. Cada una cierra con un criterio de salida verificable; no se pasa a la siguiente sin cumplirlo. Las duraciones son estimadas para un equipo de 2 a 3 personas con experiencia en Rust.

1. **Fase 0 — Preparación (1 semana)**
   - Registrarse en el portal de habilitación, elegir «Software propio», obtener SoftwareID, PIN y TestSetId.
   - Comprar el certificado de firma ONAC. Descargar anexo 1.9, XSD, política de firma y ejemplos.
   - Crear repositorio, workspace Cargo, `docker-compose.yml` con Postgres, MinIO, Vault y OTel.
   - CI: `fmt`, `clippy -D warnings`, `cargo test`, `cargo audit`, `cargo deny`, `gitleaks`.
   - Salida: `docker compose up` levanta todo y el pipeline pasa en verde.
2. **Fase 1 — Dominio y cálculos (2 semanas)**
   - Modelar factura, notas, tercero, línea, impuestos (IVA, INC, ICA), retenciones, medios de pago, con `rust_decimal`.
   - Catálogos del anexo como `enum` (tipos de documento, responsabilidades, municipios DANE, unidades, monedas).
   - Totales y redondeo; pruebas con propiedades (`proptest`) para que la suma de líneas cuadre siempre.
   - Salida: los totales de los XML de ejemplo DIAN se reproducen exactos.
3. **Fase 2 — UBL y CUFE/CUDE (2 semanas)**
   - Generador UBL 2.1 en streaming para factura, nota crédito y nota débito, con `DianExtensions` y QR.
   - CUFE, CUDE y SoftwareSecurityCode; pruebas con los vectores de ejemplo del anexo.
   - Validación XSD en CI de cada XML generado.
   - Salida: 100 % de XML pasan XSD; CUFE igual al de los ejemplos oficiales.
4. **Fase 3 — Firma y seguridad criptográfica (2 semanas)**
   - C14N, XAdES-EPES con política v2; firmador detrás de un `trait Signer` con dos implementaciones: `.p12` local (solo desarrollo) y PKCS#11/Vault.
   - WS-Security para el sobre SOAP (Timestamp, BinarySecurityToken, firma de `wsa:To`).
   - Verificar cada firma con una herramienta externa (por ejemplo `xmlsec1`) en CI.
   - Salida: firma verificada por herramienta externa; llave nunca en logs ni en disco sin cifrar.
5. **Fase 4 — Cliente DIAN y set de pruebas (2 semanas)**
   - Cliente SOAP: `GetNumberingRange`, `SendTestSetAsync`, `GetStatusZip`, `SendBillSync`, `GetStatus`.
   - Empaquetado ZIP + Base64 y nombres de archivo según el anexo.
   - Herramienta CLI `fe-cli test-set` que genera y envía el set completo con datos variados y guarda cada respuesta.
   - Salida: set de pruebas aceptado y estado HABILITADO en el portal.
6. **Fase 5 — Persistencia, API y worker (2 semanas)**
   - Esquema Postgres con migraciones `sqlx`, outbox, auditoría encadenada, consecutivos sin huecos.
   - API `axum`: crear factura, crear nota, consultar estado, descargar XML/PDF. Llave de idempotencia obligatoria.
   - Worker: envío con reintentos, AttachedDocument, PDF con QR, correo al adquirente.
   - Salida: flujo completo de punta a punta en habilitación desde la API.
7. **Fase 6 — RADIAN, contingencia y carga (2 semanas)**
   - Emitir y recibir eventos 030 a 034; buzón de recepción de facturas de proveedores.
   - Modo contingencia tipo 03 y su transmisión posterior.
   - Pruebas de carga con `k6` y benchmarks `criterion`; ajustar concurrencia.
   - Salida: metas de la sección Rendimiento cumplidas; eventos aceptados por la DIAN.
8. **Fase 7 — Endurecimiento y salida a producción (2 semanas)**
   - Pentest, revisión de configuración Docker, SBOM y firma de imágenes, plan de respaldo y restauración probado.
   - Cambiar a numeración real, clave técnica real, endpoint de producción y `ProfileExecutionID` = 1.
   - Primera factura real en paralelo con el sistema anterior; monitoreo diario el primer mes.
   - Salida: facturas reales validadas y entregadas, alarmas activas, runbook escrito.

Total estimado: unas 15 semanas. El set de pruebas (fase 4) se puede aprobar hacia la semana 9.

## Checklist para pasar el set de pruebas y salir a producción

Marque cada punto antes de enviar el set. Un rechazo cuesta un número del rango de pruebas y tiempo de diagnóstico.

**Antes de enviar el set**

- [ ] SoftwareID, PIN y TestSetId cargados desde Vault, no escritos en código.
- [ ] Prefijo, rango y clave técnica de pruebas traídos con `GetNumberingRange`.
- [ ] `ProfileExecutionID` = 2 y endpoint `vpfe-hab`.
- [ ] Todos los XML pasan XSD local.
- [ ] CUFE/CUDE recalculado desde el XML final coincide con `cbc:UUID`.
- [ ] Firma verificada con `xmlsec1`; certificado vigente y cadena completa.
- [ ] Totales cuadran a 2 decimales en cabecera, líneas e impuestos.
- [ ] Hora con zona `-05:00`; fecha dentro de la ventana permitida.
- [ ] Notas crédito y débito apuntan a facturas ya aceptadas del set, con su CUFE.
- [ ] Casos variados: persona natural y jurídica, con y sin IVA, con INC, con descuento, con cargo, moneda COP.

**Durante el set**

- [ ] Guardar cada `ApplicationResponse` y cada `StatusCode`/`ErrorMessage`.
- [ ] Ante un rechazo, corregir la regla, regenerar con un número nuevo y reenviar.
- [ ] Revisar el avance en el portal hasta ver el set «Aceptado».

**Paso a producción**

- [ ] Estado HABILITADO y fecha de inicio definida en el portal.
- [ ] Resolución de numeración real asociada al software; clave técnica real en Vault.
- [ ] `ProfileExecutionID` = 1 y endpoint `vpfe` de producción.
- [ ] RUT con responsabilidad 52.
- [ ] Respaldo y restauración de Postgres y del almacén WORM probados.
- [ ] Alarmas: certificado por vencer, rango de numeración al 80 %, outbox atrasado, tasa de rechazo DIAN.

## Riesgos y fuentes

| Riesgo | Efecto | Mitigación |
| --- | --- | --- |
| No hay librería XAdES madura en Rust | Retraso en fase 3 | Implementar C14N + XAdES propio con vectores de prueba; plan B: firmar con `xmlsec1` vía proceso aislado |
| La DIAN cambia reglas del anexo 1.9 sin nueva versión | Rechazos en producción | Suscribirse a novedades de la Caja de herramientas; reglas de validación en un módulo aparte y versionado |
| Caída o lentitud del servicio DIAN | Facturas sin validar | Outbox con reintentos, circuit breaker, contingencia tipo 03 |
| Fuga de la llave de firma | Facturación fraudulenta | HSM/Vault, revocación inmediata con la entidad certificadora, alarma de uso anómalo |
| Huecos o duplicados en la numeración | Sanción art. 652-1 E.T. | Consecutivo transaccional, idempotencia, conciliación diaria contra `GetStatus` |

**Preguntas abiertas**

- Cantidad exacta de documentos del set para su NIT: confirmar en «Detalles del set de pruebas» del portal.
- ¿Se necesitan documento soporte, nómina electrónica o POS electrónico? Cada uno suma su anexo y su set.
- ¿Hay HSM o KMS disponible desde el inicio, o se arranca con Vault?

**Fuentes**

- [Resolución DIAN 000227 de 2025 — Resolución Única](https://www.cancilleria.gov.co/normograma/compilacion/docs/resolucion_dian_0227_2025.htm)
- [Resolución DIAN 000165 de 2023 — Anexo Técnico 1.9](https://normograma.dian.gov.co/dian/compilacion/docs/resolucion%5Fdian%5F0165%5F2023.htm)
- [Oficio DIAN 1531 de 2024 — fecha de adopción del anexo 1.9](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_1531_2024.htm)
- [Resolución DIAN 000011 de 2026 — contingencia especial 20-REG](https://normograma.dian.gov.co/dian/compilacion/docs/resolucion_dian_0011_2026.htm)
- [Concepto DIAN 13246 de 2025 — software propio y adquirido](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_13246_2025.htm)
- [Concepto DIAN 15968 de 2025 — controles NIT, SoftwareID y CUFE](https://normograma.dian.gov.co/dian/compilacion/docs/oficio_dian_15968_2025.htm)
- [DIAN — Proceso de registro y habilitación](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/proceso-de-registro-y-habilitacion-como-facturador-electronico/)
- [DIAN — Requerimientos para ser facturador electrónico](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/requerimientos-para-ser-facturador-electronico/)
- [DIAN — Prepárate y Caja de herramientas](https://micrositios.dian.gov.co/sistema-de-facturacion-electronica/preparate-pasos-para-ser-facturador-electronico/)

Los detalles técnicos de CUFE, firma y web service se tomaron del Anexo 1.9 conocido; verifíquelos contra el PDF vigente de la Caja de herramientas.
