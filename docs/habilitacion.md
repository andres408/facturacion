# Habilitación ante la DIAN con `fe-cli`

Guía corta para correr el set de pruebas contra el ambiente de habilitación.
Ningún secreto se escribe en el repositorio, en variables de entorno, en la
línea de comandos ni en el historial del shell.

## 0. Datos que hay que tener

| Dato | De dónde sale | Dónde va |
| --- | --- | --- |
| SoftwareID | catálogo de participantes, "Software propio" | secreto `software_id` |
| PIN del software | lo define la empresa al registrar el software | secreto `pin` |
| TestSetId | catálogo, set de pruebas del software | secreto `test_set_id` |
| Clave técnica del rango de pruebas | catálogo, rango de numeración de habilitación | secreto `clave_tecnica` |
| Prefijo, resolución, rango y vigencia de pruebas | catálogo (mismo rango) | `numeracion` en el JSON (no es secreto) |
| Certificado de firma ONAC (`.p12`) y su contraseña | entidad de certificación | `secrets/` (archivo `0600`) o Vault Transit |
| Raíz, intermedio y CRL de la ECD | sitio de la entidad de certificación | `confianza_firma` en el JSON |
| CA del TLS de la DIAN (PEM) | cadena del servidor de habilitación, verificada por huella | `anclas_tls` en el JSON |
| URL del servicio | catálogo de participantes (anexo, pág. 710) | `url` en el JSON |

## 1. Compilar `fe-cli` (sin Rust en el host)

```bash
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/cargo \
  -e CARGO_TARGET_DIR=/target -v "$PWD:/work" -v facturacion-cargo-home:/cargo \
  -v facturacion-target:/target -w /work fe-ci-tools:1.100.1 \
  sh -c 'cargo build --release --locked -p fe-cli && cp /target/release/fe-cli /work/fe-cli'
```

El binario de habilitación se compila **sin** la feature `simulado`.

## 2. Cargar los secretos (elegir una opción)

### Opción A: archivos en `secrets/`

`secrets/` está en `.gitignore`. El directorio queda en `0700` y cada
archivo en `0600`. Cada valor se escribe sin eco y nunca aparece en la
línea de comandos:

```bash
install -d -m 0700 secrets/dian
guardar() {  # uso: guardar archivo  (pide el valor sin mostrarlo)
  ( umask 077; IFS= read -rsp "$1: " v; echo; printf '%s\n' "$v" > "secrets/dian/$1"; unset v )
}
guardar dian_software_id.txt
guardar dian_pin.txt
guardar dian_test_set_id.txt
guardar dian_clave_tecnica.txt
guardar firma_p12_contrasena.txt
install -m 0600 /ruta/al/certificado.p12 secrets/dian/firma.p12
```

En el JSON: `"secretos": { "tipo": "archivos", "directorio": "secrets/dian" }`
y `"firmador": { "tipo": "p12", "archivo": "secrets/dian/firma.p12" }`.
`fe-cli` rechaza archivos que el grupo u otros puedan escribir, y también
archivos legibles por otros dentro de un directorio que no sea `0700`. Los
symlinks se siguen, y el límite de 8 KiB y los permisos se miden sobre el
archivo destino. Con Vault, `http://` solo se admite hacia loopback o hacia
el host `vault` del compose.

### Opción B: Vault KV v2

Cada valor se pasa por la entrada estándar (`clave=-`), con el token de
Vault en un archivo:

```bash
export VAULT_ADDR=https://vault.interno:8200   # no es secreto
ruta=fe/dian/habilitacion
leer() { IFS= read -rsp "$1: " v; echo; printf '%s' "$v"; unset v; }
leer software_id    | vault kv put   -mount=secret "$ruta" software_id=-
leer pin            | vault kv patch -mount=secret "$ruta" pin=-
leer test_set_id    | vault kv patch -mount=secret "$ruta" test_set_id=-
leer clave_tecnica  | vault kv patch -mount=secret "$ruta" clave_tecnica=-
leer p12_contrasena | vault kv patch -mount=secret "$ruta" p12_contrasena=-
```

En el JSON:

```json
"secretos": { "tipo": "vault_kv", "url": "https://vault.interno:8200",
  "montaje": "secret", "ruta": "fe/dian/habilitacion",
  "token_archivo": "secrets/vault_token_fe_cli.txt",
  "anclas_tls": ["secrets/vault-ca.pem"] }
```

Para firmar con Vault Transit en lugar de un `.p12`, la llave se genera en
Transit (no exportable) y el certificado ONAC se emite sobre un CSR de esa
llave: `"firmador": { "tipo": "vault", "url": "...", "montaje": "transit",
"llave": "firma-dian", "token_archivo": "...", "cadena": "secrets/cadena.pem",
"anclas_tls": ["secrets/vault-ca.pem"] }`.

## 3. Configuración (sin secretos)

Copiar `deploy/fe-cli.ejemplo.json` a un archivo fuera del control de
versiones (por ejemplo `secrets/fe-cli.json`) y completar con los datos reales:
emisor, rango de pruebas, rutas de certificados y anclas. `fe-cli` rechaza
campos desconocidos, así que un secreto pegado por error en el JSON hace
fallar la lectura.

## 3.1 TLS mutuo (opcional, apagado)

El anexo (§7.5, pág. 323) menciona "TLS 1.2 con autenticación mutua", pero
la autenticación del servicio va por WS-Security. Antes de activarlo,
compruebe si el servidor pide certificado de cliente:

```bash
openssl s_client -connect vpfe-hab.dian.gov.co:443 -tls1_2 </dev/null 2>/dev/null \
  | grep -A20 "Acceptable client certificate CA names"
```

Si aparece esa sección (o el log muestra `CertificateRequest`), el servidor
pide certificado y hay que poner `"tls_mutuo": true` en el JSON.

- **Con `.p12`** (implementado): se presenta el mismo certificado de
  firma. La firma del handshake se delega en el firmador, así que la llave no
  sale de él. Solo funciona con TLS 1.2, porque el firmador hace RSA PKCS#1
  v1.5 y TLS 1.3 exige PSS.
- **Con Vault Transit** (solo diseño, no implementado; `fe-cli` lo rechaza):
  - Un `rustls::client::ResolvesClientCert` devuelve la cadena del
    certificado.
  - Un `rustls::sign::SigningKey`/`Signer` propio delega la firma del
    `CertificateVerify` en `transit/sign` (`pkcs1v15`, `prehashed`).
  - rustls firma dentro del handshake, en el runtime `tokio`. Como la
    llamada HTTP a Vault es bloqueante, la conexión TLS se debe abrir en un
    hilo donde se pueda bloquear (`spawn_blocking` o un conector propio que
    haga el handshake fuera del runtime), con su propio timeout.



```bash
./fe-cli --config secrets/fe-cli.json numeracion
./fe-cli --config secrets/fe-cli.json numeracion --guardar-clave secrets/dian/dian_clave_tecnica.txt
```

Imprime resolución, prefijo, rango y vigencia, pero nunca la clave técnica.
`--guardar-clave` escribe la clave del rango que coincide con el `prefijo`
y la `resolucion` del JSON (si ninguno coincide, da error) en un archivo
nuevo con permisos `0600`, sin sobrescribir uno existente. El anexo (pág. 356) indica que
`GetNumberingRange` funciona en producción. En habilitación el rango y la
clave técnica de pruebas se toman del catálogo.

## 5. Set de pruebas

```bash
# Paso 1: solo generar y correr el checklist, sin enviar nada.
./fe-cli --config secrets/fe-cli.json test-set --xsd-raiz . --sin-enviar --salida salida-habilitacion
# Paso 2: enviar.
./fe-cli --config secrets/fe-cli.json test-set --xsd-raiz . --salida salida-habilitacion
```

- Por omisión el set tiene 6 facturas, 2 notas crédito y 2 notas débito.
  Se cambia con `--facturas`, `--notas-credito` y `--notas-debito` para
  ajustarlo a lo que pide el catálogo.
- `--xsd-raiz .` usa `xmllint`, que debe estar en el `PATH`.
- Checklist: `ProfileExecutionID` 2 con el endpoint de habilitación, XSD
  local, CUFE recalculado igual a `UUID`, firma verificada, totales, zona
  `-05:00` y notas que referencian facturas aceptadas del set. Si algo
  falla, no se envía nada (código de salida 2).
- Primero se envían las facturas (`SendTestSetAsync`) y se consulta
  `GetStatusZip`. Después se envían las notas, que referencian facturas ya
  aceptadas con su CUFE real.
- Si un documento es rechazado, se muestran sus reglas y se reserva un número
  nuevo (`reenviar_con_numero`). La siguiente corrida con el mismo `--salida`
  sigue la numeración y los consecutivos de nombre desde `estado.json`.
- **Lote sin respuesta.** Si un lote tiene timeout o 5xx después de
  enviarse, **nunca** se reenvía, porque la DIAN encola los lotes y
  `GetStatus` puede dar 90 durante un rato aunque el lote haya llegado. En
  ese caso `fe-cli` consulta `GetStatus` por cada CUFE, por defecto 20
  consultas cada 30 s. Se ajusta con `--reconciliacion-consultas` y
  `--reconciliacion-ms`. Lo que siga sin resultado queda como
  `sin_respuesta`: no se reenvía y se revisa luego con `fe-cli estado <CUFE>`.
- `--sin-enviar` también reserva los números en `estado.json`.
- Para consultar a mano: `./fe-cli --config ... estado <ZipKey> --zip` o
  `estado <CUFE> --salida DIR`, que guarda el ApplicationResponse.

## 6. Dónde quedan las respuestas

Directorio `--salida` (`0700`, archivos `0600`):

| Archivo | Contenido |
| --- | --- |
| `resumen.json` | estado de cada documento: número, CUFE, código, reglas y número de reenvío |
| `checklist-facturas.json`, `checklist-notas.json` | resultado de cada punto del checklist |
| `documentos/<fv…/nc…/nd…>.xml` | XML firmados enviados |
| `respuestas/<nombre>.json` | resultado por documento |
| `respuestas/<nombre>-application-response.xml` | ApplicationResponse de la DIAN |
| `lotes/<z…>.zip.json` | ZipKey y errores de recepción de cada lote |
| `estado.json` | consecutivos persistentes; no borrarlo entre corridas |

Los XML y las respuestas contienen datos de terceros. Hay que guardarlos
como datos confidenciales y no subirlos al repositorio.

## 7. Prueba local sin DIAN

```bash
cargo run -p fe-cli --features simulado -- --simulado test-set --xsd-raiz . --salida /tmp/set
```

Usa un simulador en `127.0.0.1`, una PKI de prueba y secretos ficticios en
memoria. Es lo mismo que corre el CI (`scripts/ci-local.sh test-set-simulado`).
