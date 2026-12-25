# Pasar el proyecto a otra máquina

Guía para seguir el desarrollo en otra máquina a través de GitHub (`git@github.com:andres408/facturacion.git`). Al final está el estado del proyecto, para que una sesión nueva de Claude Code sepa por dónde va.

## 1. Antes de irse, en la máquina actual

1. Confirmar que no quede nada sin commit:
   ```bash
   git status
   ```
2. Subir los commits. `main` suele ir adelante de `origin/main`.
   ```bash
   git push origin main
   ```
3. El repositorio en GitHub debe ser **privado**.
4. Copiar la memoria de Claude Code a un medio seguro (USB, un drive personal). Ver la sección 3.

## 2. Lo que NO viaja por GitHub

| Qué | Dónde está | Qué hacer en la máquina nueva |
|---|---|---|
| Secretos de desarrollo (contraseñas de Postgres, MinIO, token de Vault, llaves de la API) | `secrets/` (ignorado) | Volver a generarlos con `scripts/generar-secretos-dev.sh`. **No copiarlos.** |
| Datos reales de habilitación (SoftwareID, PIN, TestSetId, clave técnica, `.p12`) | Vault o `secrets/` | Volver a cargarlos según [habilitacion.md](habilitacion.md). Nunca por chat ni por git. |
| Memoria de Claude Code | `~/.claude/projects/<ruta-del-proyecto>/memory/` | Copiarla a mano (sección 3). |
| Volúmenes de Docker (base, MinIO, caché de cargo y Trivy) | Docker local | Nada: se crean solos. La primera compilación tarda más. |
| Imágenes de Docker | Docker local | Nada: se construyen con `scripts/ci-local.sh` y `docker compose build`. |
| Historial de conversaciones de Claude | `~/.claude/` | No viaja. La sesión nueva retoma con `CLAUDE.md`, la memoria y este documento. |
| Configuración personal de Claude Code | `.claude/settings.local.json` (ignorado) | Opcional. |

Lo que **sí** viaja: los agentes (`.claude/agents/`), el hook (`.claude/hooks/proteger.py`), `.claude/settings.json`, `CLAUDE.md`, todo el código, las migraciones y la caja de herramientas DIAN en `docs/dian/caja/`.

## 3. Memoria de Claude Code

La carpeta lleva la ruta del proyecto, con `-` en lugar de `/`. Con el proyecto en `/home/user/proyectos/facturacion` es:

```
~/.claude/projects/-home-user-proyectos-facturacion/memory/
```

- Con la **misma ruta** en la máquina nueva: copiar la carpeta `memory/` tal cual.
- Con **otra ruta**: abrir Claude Code una vez en el proyecto para que cree su carpeta y copiar ahí los archivos de `memory/`.
- Si se pierde la memoria, la sección 6 de este documento alcanza para retomar.

## 4. Requisitos de la máquina nueva

- Docker con compose v2. **No hace falta Rust**: todo compila en contenedores.
- `python3`: el hook de `.claude/hooks/proteger.py` lo necesita. Sin él, las herramientas de los agentes fallan.
- `git`, con una llave SSH registrada en GitHub.
- Unos 15 GB libres para imágenes, la caché de cargo y la de Trivy.
- **Mac con chip M1/M2/M3 (ARM)**: alguna imagen fijada por digest podría no tener variante ARM. Si un `pull` falla, actualizar el digest a uno multi-arquitectura.
- **Windows**: trabajar dentro de **WSL2**, con el proyecto en el sistema de archivos de Linux. Desde Windows se pierden los permisos de ejecución de los scripts y el `0700` de `secrets/`, y los fines de línea CRLF rompen los scripts.

## 5. Arranque en la máquina nueva

```bash
git clone git@github.com:andres408/facturacion.git
cd facturacion
scripts/generar-secretos-dev.sh
docker compose up -d --wait
scripts/ci-local.sh
```

- `docker compose up -d --wait` debe dejar todos los servicios en `healthy`, y `fe-migrar` debe salir con 0.
- `scripts/ci-local.sh` debe terminar con "Todos los pasos pasaron".
- Si sobra espacio en disco, `TRIVY_CACHE_VOLUMEN=1 scripts/ci-local.sh` guarda la base de Trivy en un volumen.

Después, abrir Claude Code en el proyecto con `claude --agent orquestador`, o en la app de escritorio, y pedir: "verifica el stack y sigue con la fase siguiente".

## 6. Estado del proyecto

Las fases están en [requisitos_proyecto_facturacion_docker_rust.md](../requisitos_proyecto_facturacion_docker_rust.md). Cada fase cerrada tiene su commit.

| Fase | Estado |
|---|---|
| 0. Base: workspace, Docker, compose, CI | Aprobada |
| 1. Dominio y cálculos (`fe-domain`) | Aprobada |
| 2. UBL 2.1 y CUFE/CUDE (`fe-ubl`, `fe-crypto`) | Aprobada |
| 3. Firma XAdES-EPES y WS-Security | Aprobada |
| 4. Cliente DIAN y set de pruebas (`fe-dian`, `fe-cli`) | Aprobada **solo contra el simulador** |
| 5A. Persistencia y API (`fe-store`, `fe-api`) | Aprobada |
| 5B. Worker, AttachedDocument, PDF con QR y correo | Aprobada |
| 6A. RADIAN 030-034 y buzón de recepción | Aprobada |
| 6B. Contingencia tipo 03, carga con k6 y criterion | Aprobada, con la meta de carga sin cumplir con el worker activo (ver README, "Rendimiento") |
| 7. Endurecimiento y producción | En curso: respaldo, restauración y avisos listos |

### Lo que falta para el envío real a la DIAN

Depende de los datos del usuario; ver [habilitacion.md](habilitacion.md):

- SoftwareID, PIN, TestSetId, clave técnica y rango de numeración del catálogo de habilitación.
- Certificado ONAC `.p12` o llave en Vault Transit, con la cadena y la CRL de la ECD.
- CA del TLS de la DIAN, verificada por huella, y la URL del catálogo.
- SMTP real con TLS y proxy de salida (egress allowlist) hacia `*.dian.gov.co` y el SMTP.

### Puntos a verificar en habilitación

- Si la DIAN pide TLS mutuo (existe soporte opcional con `.p12`).
- Si `GetStatus` responde por CUDE de eventos y si `GetStatus`/`GetXmlByDocumentKey` responden para documentos de terceros.
- Los supuestos sin documentar: StatusCode 98 o vacío significa "en proceso", y la regla 90 significa "duplicado".
- El OID donde cada ECD pone el NIT en el certificado (hoy se usan `1.3.6.1.4.1.23267.2.3` y `serialNumber`).

### Reglas de trabajo, que el hook y `CLAUDE.md` hacen cumplir

- Los commits y pushes los hace siempre el usuario. Los agentes no.
- Nada de archivos `.env` reales: solo plantillas como `.env.example`.
- Ningún secreto en código, pruebas, logs ni compose.
- Las migraciones ya commiteadas son inmutables. Cada cambio de esquema va en una migración nueva.
- Los agentes no ejecutan `docker rmi`, `prune` ni `down -v`.
