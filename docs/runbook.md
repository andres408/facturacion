# Runbook de operación

Qué hacer ante cada aviso y cómo recuperar los datos. Los comandos se corren en
la raíz del proyecto, en la máquina del stack.

Los que copian o borran volúmenes usan el nombre del proyecto. Expórtelo antes, según
el stack (en desarrollo es `facturacion`):

```bash
export FE_PROYECTO=facturacion-prod
```

La instalación en la VPS, el desbloqueo de Vault y su recuperación están en
[despliegue-vps.md](despliegue-vps.md).

## Respaldos

`fe-respaldo` guarda cada hora la base (`pg_dump`) y los documentos nuevos del
almacén (XML, respuestas de la DIAN, PDF). Todo va cifrado y cada volcado se
relee completo antes de darlo por bueno.

| Qué | Cuánto se guarda |
| --- | --- |
| Base | Los 48 más recientes y el último de cada día durante 35 días |
| Documentos | Siempre: nunca se borran del respaldo |

```bash
docker compose exec fe-respaldo respaldo respaldar
```

```bash
docker compose exec fe-respaldo respaldo listar
```

**No entran en el respaldo y hay que custodiar aparte**, fuera del servidor:

- `respaldo_clave`: sin ella no se abre ningún respaldo.
- `fe_pii_clave`: sin ella no se leen los datos de los adquirentes.
- Las 5 llaves de desbloqueo de Vault. En producción, el certificado, el PIN y la
  clave técnica están en Vault, y su copia diaria sí va con los respaldos, pero solo
  se abre con 3 de esas llaves. El Vault de desarrollo vive en memoria.

**Antes de producción:**

- `FE_RESPALDO_DESTINO` debe apuntar a otro sitio. En desarrollo es un volumen
  de la misma máquina: no protege si se pierde la máquina. Acepta cualquier
  ruta de rclone. Las credenciales del destino van como Docker secret, el
  destino con bloqueo de borrado y la salida a internet solo hacia él
  (`FE_SALIDA_RESPALDO_HOST` en `docker-compose.salida.yml`). Van en
  `secrets/produccion/respaldo_rclone.txt` (ver despliegue-vps.md).
- **Pérdida posible: hasta una hora de registros de la base.** De esa hora solo
  queda en el almacén lo que el worker ya había subido. Con
  `docker-compose.wal.yml` (archivo continuo de WAL) baja a segundos: úselo
  siempre en producción.
- Repetir `scripts/probar-restauracion.sh` con cada versión y un ensayo con el
  respaldo real cada trimestre.

Si la base tiene menos emisores o documentos que el respaldo anterior, no se
respalda: así una base vacía o equivocada no desplaza a los buenos. Si falta
algún documento que cita la base, la base se respalda igual y salta
`FeRespaldoObjetosFaltantes`. El nombre dice cuántos tiene
(`fecha-emisores-documentos`).

Si lo que falla es la copia de los objetos, la base se guarda en cada reintento
(cada 15 minutos): `FeRespaldoAtrasado` avisa aunque el volcado exista, y los 48
respaldos recientes cubren unas 12 horas. Los diarios se conservan.

## Se perdió solo el almacén (MinIO)

La base está sana: no la restaure. Detenga la emisión y aparte el volumen dañado:

```bash
docker compose stop fe-api fe-worker fe-respaldo
```

```bash
docker compose rm -sf minio minio-permisos
```

```bash
docker run --rm -v ${FE_PROYECTO:?}_minio-data:/de:ro -v ${FE_PROYECTO}_minio-apartado-$(date +%Y%m%d-%H%M):/a busybox:1.38.0 sh -c 'cp -a /de/. /a/ && du -sh /de /a'
```

**Solo si la copia terminó sin errores** y los dos tamaños coinciden:

```bash
docker volume rm ${FE_PROYECTO:?}_minio-data
```

Después levante MinIO vacío, cree el bucket y reponga los objetos:

```bash
docker compose up -d --wait minio
```

```bash
docker compose run --rm minio-init
```

```bash
docker compose --profile restaurar run --rm fe-restaurar restaurar-objetos
```

Repone lo que falte y lista como `objeto-faltante` lo que no estaba en el
respaldo o estaba dañado. Se puede repetir. Al terminar, `docker compose up -d
--wait`.

Lo que siga faltando se perdió: búsquelo en el volumen apartado, en el correo del
adquirente o en la DIAN. La alerta sigue activa mientras falte; si
la silencia en Alertmanager, hágalo con fecha de fin, porque el silencio también
oculta una pérdida nueva.

## Restaurar la base con el archivo de WAL

Es la primera opción si se usa `docker-compose.wal.yml`: recupera hasta los
últimos segundos, o hasta una hora exacta anterior a un error. Exporte
`COMPOSE_FILE` como indica ese archivo.

En una máquina nueva hacen falta los mismos `secrets/` y el volumen o destino de
los respaldos, y **restaurar antes de levantar el stack completo**.

1. Detenga la emisión. Al parar, `fe-wal` sube el WAL que ya tenía:

   ```bash
   docker compose stop fe-api fe-worker fe-respaldo fe-wal
   ```

2. Aparte el volumen dañado:

   ```bash
   docker compose rm -sf postgres
   ```

   ```bash
   docker run --rm -v ${FE_PROYECTO:?}_pg-data:/de:ro -v ${FE_PROYECTO}_pg-apartado-$(date +%Y%m%d-%H%M):/a busybox:1.38.0 sh -c 'cp -a /de/. /a/ && du -sh /de /a'
   ```

   **Solo si la copia terminó sin errores** y los dos tamaños coinciden, bórrelo y
   cree uno vacío (sin arrancar Postgres):

   ```bash
   docker volume rm ${FE_PROYECTO:?}_pg-data
   ```

   ```bash
   docker compose run --rm --no-deps --entrypoint true postgres
   ```

3. Vea las copias base y restaure. Sin argumentos usa la última y todo el WAL:

   ```bash
   docker compose --profile restaurar run --rm fe-wal-restaurar listar
   ```

   ```bash
   docker compose --profile restaurar run --rm fe-wal-restaurar restaurar
   ```

   Para volver a una hora de Colombia, anterior a un error:

   ```bash
   docker compose --profile restaurar run --rm fe-wal-restaurar restaurar "2026-12-24 10:30:00-05"
   ```

   - La primera carpeta del nombre es la *generación*: cambia cada vez que la base
     se restauró o se creó de nuevo. Si hay más de una, pide elegir: agregue el
     nombre completo de la copia antes de la hora. La más reciente puede ser una
     base vacía creada por error.
   - La copia debe haber *terminado* antes de la hora pedida. Si Postgres no
     arranca y su log dice que la hora es anterior a la copia, o que terminó sin
     llegar a la hora, vacíe el volumen (paso 2) y elija la copia anterior o quite
     la hora.
   - Si avisa de un `HUECO`, falta WAL y no se puede pasar de ahí. Pruebe otra
     copia; si no la hay, compare hasta dónde llega con
     `docker compose --profile restaurar run --rm -e FE_WAL_ACEPTAR_HUECO=1
     fe-wal-restaurar restaurar` y el volcado de la sección siguiente.

4. Arranque Postgres, que aplica el WAL, y compruebe que terminó (`f`). Después
   borre el WAL copiado, que ya no hace falta:

   ```bash
   docker compose up -d --wait postgres minio
   ```

   ```bash
   docker compose exec postgres psql -U facturacion -d facturacion -Atc "SELECT pg_is_in_recovery()"
   ```

   ```bash
   docker compose exec postgres rm -rf /var/lib/postgresql/data/restaurar-wal
   ```

5. Reponga los objetos si también se perdió MinIO (antes, `docker compose run
   --rm minio-init`) y adelante los contadores que no deben repetirse ante la DIAN:

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar restaurar-objetos
   ```

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar adelantar-contadores
   ```

6. Siga en el paso 5 de la sección siguiente y pida la lista de `huerfanos`. Con
   todo el WAL debe salir casi vacía; **si restauró a una hora anterior, lo emitido
   después sí falta** y hay que adelantar los consecutivos.

Al arrancar, `fe-wal` detecta la base restaurada (también desde un volcado) y
empieza otra generación con su copia base, sin tocar la anterior, que se borra
cuando la nueva tiene 7 copias.

- Si el destino de los respaldos falla, el WAL se acumula en el volumen `wal-cola`
  sin tope; `FeWalAtrasado` avisa a los 10 minutos.
- Un `docker compose up` sin `COMPOSE_FILE` deja de archivar el WAL y quita también
  su alerta. Compruebe `docker compose ps fe-wal` después de cada despliegue.
- Cada stack necesita su propio `FE_WAL_DESTINO`. **No haga ensayos contra el
  destino real:** un `fe-wal` de prueba acabaría borrando las generaciones de
  producción.
- Para dejar de usar el archivo de WAL, detenga `fe-wal` y borre la ranura. Si no,
  Postgres guarda hasta 4 GB de WAL para nadie:

  ```bash
  docker compose exec postgres psql -U facturacion -d facturacion -c "SELECT pg_drop_replication_slot('fe_wal')"
  ```

## Restaurar la base desde un volcado

Restaurar una base anterior tiene un riesgo fiscal: el sistema volvería a usar
números de factura que la DIAN ya recibió. Por eso **no se emite** hasta
terminar el paso 5.

1. Detenga la emisión:

   ```bash
   docker compose stop fe-api fe-worker fe-respaldo
   ```

2. Deje una base vacía. Primero copie el volumen dañado, que puede servir para
   recuperar lo que falte, y compruebe que la copia tiene contenido:

   ```bash
   docker compose rm -sf postgres
   ```

   ```bash
   docker run --rm -v ${FE_PROYECTO:?}_pg-data:/de:ro -v ${FE_PROYECTO}_pg-apartado-$(date +%Y%m%d-%H%M):/a busybox:1.38.0 sh -c 'cp -a /de/. /a/ && du -sh /de /a'
   ```

   **Solo si la copia terminó sin errores** y los dos tamaños coinciden:

   ```bash
   docker volume rm ${FE_PROYECTO:?}_pg-data
   ```

   Después levante Postgres y el almacén y cree los roles:

   ```bash
   docker compose up -d --wait postgres minio
   ```

   ```bash
   docker compose run --rm minio-init
   ```

   ```bash
   docker compose run --rm fe-migrar
   ```

3. Elija el respaldo y restaure. Sin nombre usa el último. Se niega si la base
   tiene datos. Repone además los objetos que falten en el almacén, verificados
   contra su SHA-256, y adelanta los nombres de archivo y los números de evento
   para que no se repitan ante la DIAN. Si termina con objetos faltantes, la base
   ya quedó restaurada: corrija la causa y use `restaurar-objetos`.

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar listar
   ```

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar restaurar
   ```

4. Aplique las migraciones posteriores al respaldo:

   ```bash
   docker compose run --rm fe-migrar
   ```

5. Revise los consecutivos. La restauración lista como `emitido-sin-registro`
   las facturas y notas que están en el almacén y no en la base: se emitieron
   después del respaldo. **La lista puede estar incompleta:** no incluye lo que
   aún no se había subido, y si también se perdió el almacén solo muestra lo que
   tenga el respaldo. Pregunte siempre al ERP y al portal de la DIAN cuál fue el
   último número. Si la restauración se cortó antes de mostrar la lista, pídala:

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar huerfanos
   ```

   Revise todos los rangos, también los de notas y contingencia, y deje cada uno
   después del último usado, con margen: un salto es mejor que un número
   repetido. Queda en la auditoría:

   ```bash
   docker compose run --rm fe-admin rango listar
   ```

   ```bash
   docker compose --profile restaurar run --rm fe-restaurar avanzar ID_DEL_RANGO SIGUIENTE
   ```

6. Arranque sin `fe-worker` y revise la contingencia: el periodo vuelve a como
   estaba en el respaldo. Si estaba abierto y ya se había cerrado, restablézcalo
   antes de emitir (`POST /v1/contingencia/restablecer`); si se abrió después,
   ábralo de nuevo.

   ```bash
   docker compose up -d --wait fe-api
   ```

   Después arranque lo demás, haga un respaldo nuevo (con `--forzar`, porque la
   base tiene menos documentos que antes) y compruebe la auditoría:

   ```bash
   docker compose up -d --wait
   ```

   ```bash
   docker compose exec fe-respaldo respaldo respaldar --forzar
   ```

   ```bash
   docker compose exec fe-worker /usr/local/bin/servicio auditoria
   ```

7. Ponga al día lo que quedó fuera:
   - Las facturas `emitido-sin-registro` están firmadas y numeradas, pero el
     sistema no las conoce. Consulte cada una en la DIAN con su CUFE. Si no la
     recibió, hay que transmitir ese mismo XML dentro del plazo (48 h en
     contingencia). **No hay todavía una herramienta para registrarlas ni para
     transmitirlas:** es el principal motivo para usar el archivo de WAL en
     producción.
   - Los `evento-sin-registro` son eventos RADIAN y los `recibido-sin-registro`,
     facturas de proveedores que hay que volver a cargar. Consulte los eventos en
     la DIAN antes de emitirlos otra vez.
   - El ERP no debe reenviar esas facturas con su `Idempotency-Key`: la llave
     también se perdió y saldrían con otro número.
   - Lo que estaba en cola se reenvía solo. Si la DIAN ya lo tenía, el worker
     lo reconoce y consulta su estado. Algún adquirente puede recibir un correo
     repetido.

## Avisos

Prometheus evalúa las reglas ([alertas.yml](../deploy/prometheus/alertas.yml)) y
Alertmanager las envía por correo: las críticas cada hora hasta resolverse, las
demás cada 12 horas. En desarrollo llegan a mailpit. Para verlos en
<http://127.0.0.1:8025>:

```bash
docker compose --profile ui up -d
```

| Aviso | Qué hacer |
| --- | --- |
| `FeContingenciaPlazoVencido` | Incumplimiento del plazo de 48 h. Revise los fallidos y el estado de la DIAN, y vuelva a transcribir las rechazadas. |
| `FeContingenciaPorVencer` | Lo mismo, antes de que venza. |
| `FeContingenciaRechazada`, `FeContingenciaRechazoNuevo` | Corrija la factura y use `POST /v1/documentos/{id}/transcripcion` (README, Contingencia). |
| `FeContingenciaActiva` | Si el inconveniente terminó, `POST /v1/contingencia/restablecer`. Envíe la carta a la DIAN. |
| `FeOutboxFallidos` | Vea la causa con `fallidos`, corríjala y use `reencolar <id>`. |
| `FeRangoPorAgotarse`, `FeRangoPorVencer` | `docker compose run --rm fe-admin rango listar`. Pida otra resolución y regístrela ("Cambiar de resolución" en [despliegue-vps.md](despliegue-vps.md)), o desactive el rango si ya no lo usa. |
| `FeSubidaAtrasada` | MinIO caído o sin espacio. La emisión sigue; el XML está a salvo en la base. |
| `FeRespaldoAtrasado` | `docker compose logs fe-respaldo`. Suele ser espacio o acceso al destino. |
| `FeRespaldoObjetosFaltantes` | Vea los nombres en los logs de `fe-respaldo`. Si están en otro sitio, repóngalos; ver "Se perdió solo el almacén". |
| `FeWalAtrasado` | `docker compose logs fe-wal`. Mientras dure, una caída pierde lo emitido desde la última copia. |
| `FeWalSinCopiaBase` | `docker compose logs fe-wal`: la copia base falla y se reintenta cada 15 min. |
| `FeVaultSellado` | Desbloquee Vault con 3 llaves ([despliegue-vps.md](despliegue-vps.md)). Hasta entonces no se emite. |
| `FeVaultSinCopia` | `docker compose logs fe-vault-respaldo fe-respaldo`. |
| `FeCertificadosPorVencer` | Renueve los certificados internos (despliegue-vps.md). Si vencen, se detiene todo. |
| `FeServicioCaido` | `docker compose ps` y los logs del servicio. |
| `FeAvisosFallidos` | El correo de avisos no sale: revise el SMTP de Alertmanager. |
| `Fe…SinDatos` | El servicio que publica la métrica está caído. |

Si cambia las reglas o la configuración de avisos, reinicie los dos servicios:
`docker compose up -d` no detecta cambios en esos archivos.

```bash
docker compose restart prometheus alertmanager
```

Los subcomandos del worker se corren así:

```bash
docker compose exec fe-worker /usr/local/bin/servicio fallidos
```

**Producción:** el SMTP y los destinatarios salen de los ajustes y de
`secrets/produccion/` (despliegue-vps.md). Alertmanager y el respaldo remoto solo
salen a internet con `docker-compose.salida.yml`: exporte `COMPOSE_FILE` como
indica ese archivo antes de usar cualquier comando de esta guía, o un
`docker compose up` quitaría la salida. Si la máquina entera se cae, nadie
avisa: hace falta además una vigilancia externa de `/health`.
