# Producción en una sola máquina (VPS)

El mismo procedimiento sirve para ensayar en su equipo y para la VPS; donde
cambia algo, se indica. `scripts/probar-produccion.sh` lo recorre entero con datos
ficticios en unos minutos, sin tocar nada más.

## Qué necesita

| | Ensayo local | VPS |
| --- | --- | --- |
| Máquina | Su equipo, con unos 4 GB de memoria libres | Linux de 64 bits (x86), 2 núcleos o más, 8 GB de memoria, 80 GB de disco |
| Docker con Compose 2.24.4 o posterior | Sí | Sí |
| Dominio apuntando a la IP | No (`localhost`) | Sí |
| Puertos abiertos | Ninguno | 80 y 443; SSH solo con llave |
| Correo | No (mailpit) | SMTP con TLS |
| Datos de la DIAN y certificado | No | Sí ([habilitacion.md](habilitacion.md)) |

En la VPS, además: discos cifrados si el proveedor lo permite, swap desactivado
(`swapoff -a` y fuera de `/etc/fstab`), actualizaciones de seguridad automáticas y
hora sincronizada. Docker abre sus puertos por encima de `ufw`: aquí solo publica
80 y 443 (y Grafana en `127.0.0.1` con el perfil `ui`).

## 1. Preparar

En la VPS, clone el repositorio. Para ensayar en su equipo, use **otra copia** del
repositorio: con el archivo `.env` en la carpeta, todos los `docker compose` de esa
carpeta pasan a ser de producción.

Copie la plantilla `.env.example` con el nombre `.env` y edítela (elija el bloque VPS
o el de ensayo). En la VPS son obligatorios `FE_DOMINIO`, `FE_ACME_CORREO`, el SMTP y
los remitentes. Después:

```bash
scripts/preparar-produccion.sh
```

Crea en `secrets/produccion/` contraseñas aleatorias, la CA interna y los
certificados de Postgres, MinIO y Vault.

**Guarde fuera de la máquina una copia cifrada de toda la carpeta
`secrets/produccion/` y del archivo de ajustes**, y repítala cuando cambien (al
terminar el punto 6, sobre todo). Sin ella no se puede restaurar en otra máquina: ahí
están la clave de los respaldos, la de los datos personales, las contraseñas de la
base y las credenciales del ERP y del destino remoto. Después borre `tls/ca.key` de
la VPS; solo hace falta para renovar.

Construya las imágenes (tarda; en una VPS pequeña es mejor construirlas en otro
equipo y pasarlas con `docker save` y `docker load`):

```bash
docker compose build
```

## 2. Iniciar Vault (una sola vez)

```bash
docker compose up -d --wait vault
```

```bash
docker compose exec vault vault operator init -key-shares=5 -key-threshold=3
```

Muestra **5 llaves de desbloqueo y un token raíz, y no los vuelve a mostrar**.
Entregue cada llave a una persona o gestor de contraseñas distinto: hacen falta 3
para abrir Vault, y sin ellas se pierde la llave de firma. No las guarde en la VPS.

Desbloquee, repitiendo el comando con 3 llaves distintas (se piden sin mostrarse):

```bash
docker compose exec vault vault operator unseal
```

Entre con el token raíz y configure los accesos de cada servicio:

```bash
docker compose exec vault vault login
```

```bash
scripts/configurar-vault.sh
```

## 3. Certificado de firma y secretos de la DIAN

*En un ensayo local sin datos de la DIAN, pase al punto 4.*

**Primero pase el set de pruebas de la DIAN** con `fe-cli` y el `.p12`, en su equipo
([habilitacion.md](habilitacion.md)): el stack no lo envía. Lo que emita aquí, también
en habilitación, queda guardado 10 años sin poder borrarse.

Importe el `.p12`. La llave queda en Vault y no se puede sacar:

```bash
scripts/importar-p12.sh /ruta/al/certificado.p12
```

Si la entidad acepta una solicitud de firma (CSR), es mejor que la llave nazca en
Vault y nunca exista fuera: ver el comentario inicial de
[vault.rs](../crates/fe-crypto/src/firmador/vault.rs).

Cargue los secretos. Las referencias (`software-1`, `rango-1`) son las que tendrán
el emisor (`secretos_ref`) y el rango (`clave_tecnica_ref`) en la base. Esta función
pide cada valor sin mostrarlo ni dejarlo en el historial:

```bash
guardar() { local v; IFS= read -rsp "$3: " v; echo; printf '%s' "$v" | docker compose exec -T vault vault kv "$1" -mount=secret "fe/$2" "$3=-"; }
```

```bash
guardar put software-1 software_id
```

```bash
guardar patch software-1 pin
```

```bash
guardar put rango-1 clave_tecnica
```

En `secrets/produccion/certificados/` deje, en PEM, `dian-ca.pem` (CA del TLS de la
DIAN) y `smtp-ca.pem` (CA de su proveedor de correo). `firma-cadena.pem` lo crea la
importación. El usuario y la contraseña del SMTP van en
`secrets/produccion/smtp_usuario.txt` y `smtp_clave.txt`.

En los ajustes ponga `FE_FIRMA=vault`, `FE_SECRETOS=vault` y `FE_DIAN=produccion` (o
`habilitacion`, si antes quiere enviar pruebas desde aquí). El ambiente del emisor en el
punto 5 debe ser el mismo: el worker no envía un documento al otro ambiente.

Al terminar, **anule el token raíz**. Si vuelve a hacer falta, se genera otro con 3
llaves (`vault operator generate-root`):

```bash
docker compose exec vault vault token revoke -self
```

## 4. Levantar

Cree la credencial del ERP (muestra el token una sola vez):

```bash
scripts/preparar-produccion.sh cliente erp NIT_SIN_DV
```

```bash
docker compose up -d --wait
```

Compruebe la entrada. En la VPS, `https://SU_DOMINIO/health` debe responder `ok`; el
certificado de Let's Encrypt se pide y se renueva solo (al usarlo acepta sus términos). En el ensayo local:

```bash
curl --cacert secrets/produccion/tls/ca.crt https://localhost:8443/health
```

## 5. Registrar el emisor y sus rangos

Escriba los datos del RUT en un JSON (el bloque `emisor` de
[fe-cli.ejemplo.json](../deploy/fe-cli.ejemplo.json) sirve de modelo) y regístrelo con
la referencia que usó en Vault para el SoftwareID y el PIN.

En un ensayo o con `FE_DIAN=habilitacion`:

```bash
docker compose run --rm -T fe-admin emisor crear --datos - --ambiente pruebas --secretos-ref software-1 < emisor.json
```

Con `FE_DIAN=produccion` (no se puede devolver a pruebas):

```bash
docker compose run --rm -T fe-admin emisor crear --datos - --ambiente produccion --secretos-ref software-1 < emisor.json
```

Copie cada resolución tal como la entrega la DIAN; esos datos no se pueden cambiar
después (si se equivoca y no la ha usado, `rango eliminar`):

```bash
docker compose run --rm fe-admin rango crear NIT_SIN_DV --clase factura --prefijo FE --resolucion NUMERO --desde 1 --hasta 5000 --vigencia-desde AAAA-MM-DD --vigencia-hasta AAAA-MM-DD --clave-tecnica-ref rango-1
```

Las notas llevan numeración propia, sin resolución, con un prefijo distinto:

```bash
docker compose run --rm fe-admin rango crear NIT_SIN_DV --clase nota-credito --prefijo NC
```

```bash
docker compose run --rm fe-admin rango crear NIT_SIN_DV --clase nota-debito --prefijo ND
```

Para poder facturar en contingencia registre también ese rango: con `--contingencia` y
sin `--clave-tecnica-ref`. Revise el resultado y lo que queda de cada rango:

```bash
docker compose run --rm fe-admin rango listar
```

**De pruebas a producción.** Desactive los rangos de pruebas, espere a que terminen los
envíos y ejecute lo siguiente (no se puede deshacer). Después cambie a
`FE_DIAN=produccion`, aplique con `docker compose up -d --wait` y registre los rangos
reales, con su clave técnica en Vault bajo otra referencia (`rango-2`). Los de notas se
pueden reactivar con `rango activar`; siguen donde iban:

```bash
docker compose run --rm fe-admin emisor pasar-a-produccion NIT_SIN_DV
```

## 6. Antes de facturar de verdad

- **Respaldo fuera de la VPS.** Escriba el destino en
  `secrets/produccion/respaldo_rclone.txt`. Por ejemplo, para un S3:

  ```ini
  [remoto]
  type = s3
  provider = Other
  endpoint = https://s3.example.com
  force_path_style = true
  access_key_id = …
  secret_access_key = …
  ```

  Descomente las tres variables de respaldo en los ajustes. Active en el proveedor
  el bloqueo de borrado o las versiones, con una regla que elimine las versiones
  antiguas de la carpeta de WAL a los 30 días: se reescribe cada pocos segundos.
  Aplique el cambio, respalde y compruebe que ya está en el destino:

  ```bash
  docker compose up -d --wait
  ```

  ```bash
  docker compose exec fe-respaldo respaldo respaldar
  ```

  ```bash
  docker compose exec fe-respaldo respaldo listar
  ```

  ```bash
  docker compose exec fe-wal wal listar
  ```
- **Restaure una vez** desde ese destino en otra máquina, siguiendo
  [runbook.md](runbook.md).
- **Vigilancia externa** de `https://SU_DOMINIO/health`: si cae la máquina entera,
  sus propios avisos no salen. Actívele también el aviso de vencimiento del
  certificado HTTPS: nada dentro de la VPS lo vigila.
- **Provoque un aviso** (por ejemplo, `docker compose stop fe-worker` unos minutos)
  y confirme que llega el correo.

## Después de cada reinicio de la máquina

Vault arranca **sellado**: hasta desbloquearlo no se emite (la API responde 503) y
llega el aviso `FeVaultSellado`. Las consultas siguen funcionando. Repita el comando
con 3 llaves:

```bash
docker compose exec vault vault operator unseal
```

Es a propósito: con las llaves en la misma VPS, quien la robe firma facturas a su
nombre. Si no puede haber alguien disponible, la alternativa es el desbloqueo
automático con un KMS de nube.

## Actualizar

Haga un respaldo, traiga los cambios con `git pull` y recree lo que cambió:

```bash
docker compose exec fe-respaldo respaldo respaldar
```

```bash
docker compose build
```

```bash
docker compose up -d --wait
```

Si cambió la imagen o la configuración de Vault, hay que desbloquearlo.

## Renovar los certificados internos

Duran 2 años y `FeCertificadosPorVencer` avisa 30 días antes. Traiga `ca.key` a
`secrets/produccion/tls/`, ejecute esto y bórrela de nuevo. Vault queda sellado:

```bash
scripts/generar-certificados.sh --renovar
```

```bash
docker compose up -d --force-recreate --no-deps postgres minio vault fe-respaldo
```

El certificado de firma de la DIAN también vence: importe el nuevo `.p12` con el
mismo script, cambie `FE_FIRMA_VERSION` por la versión que indique y ejecute
`docker compose up -d --wait` enseguida: entre los dos pasos un reinicio dejaría de
emitir (falla sin firmar nada mal).

## Cambiar de resolución

Cuando un rango se acerca a su fin o a su vencimiento, cargue la clave técnica nueva en
Vault con otra referencia (punto 3; hace falta un token raíz) y registre el rango nuevo
(punto 5). Se usa primero el que empezó antes, así que pueden convivir. Si la DIAN
habilita de nuevo los números que sobraron, desactive antes el rango viejo:

```bash
docker compose run --rm fe-admin rango desactivar ID_DEL_RANGO
```

`FeRangoPorAgotarse` avisa al 80 % de uso y `FeRangoPorVencer`, 30 días antes.
Registrar el rango nuevo apaga el aviso: compruebe que su vigencia empieza antes de que
el actual venza o se agote, porque en un hueco entre los dos no se puede facturar.

Si cambia el RUT (dirección, responsabilidades), envíe el JSON completo. Todo queda en
la auditoría:

```bash
docker compose run --rm -T fe-admin emisor actualizar NIT_SIN_DV --datos - < emisor.json
```

## Rotar las credenciales de Vault

Si sospecha que se filtraron, entre con un token raíz (`vault login`) y repita
`scripts/configurar-vault.sh`: anula las anteriores y reinicia los agentes.
Al terminar, anule ese token: `docker compose exec vault vault token revoke -self`.

## Se perdió Vault

La copia diaria va con los respaldos y se abre con las **mismas 5 llaves de
siempre**. Si el volumen está dañado, cópielo y quítelo antes (`docker compose rm -sf
vault` y `docker volume rm facturacion-prod_vault-data`). Inicie un Vault vacío
(pasos del punto 2, hasta `vault login`; sus llaves son temporales) y restaure:

```bash
docker compose --profile restaurar run --rm -T --entrypoint sh fe-restaurar -c 'respaldo vault >&2 && cat "$(ls /trabajo/vault/*.snap | tail -n 1)"' | docker compose exec -T vault sh -c 'cat > /tmp/v.snap && vault operator raft snapshot restore -force /tmp/v.snap; rm -f /tmp/v.snap'
```

Vault queda sellado: desbloquéelo con las llaves **originales** y reinicie los
agentes. Si había repetido `configurar-vault.sh` después de esa copia, repítalo otra vez
(con un token raíz; `vault operator generate-root` si lo anuló) y anule el token al
terminar: `docker compose exec vault vault token revoke -self`.

```bash
docker compose restart fe-vault-api fe-vault-worker fe-vault-respaldo
```

## Lo que esta instalación no cubre

- Una sola máquina: si cae, no se factura hasta recuperarla. Use la contingencia
  tipo 03 (README) si se alarga.
- Entre la entrada y `fe-api`, y hacia Loki y Prometheus, el tráfico va sin cifrar dentro
  de la propia máquina, por redes internas de Docker.
- Quien sea administrador de la VPS puede leer la memoria y pedir firmas mientras
  Vault esté abierto. Limite ese acceso.
- La auditoría de Vault queda en los logs del contenedor (los últimos 100 MB). Si
  necesita conservarla más, envíela fuera de la VPS.
