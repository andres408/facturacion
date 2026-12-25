//! Dependencias de los endpoints `/v1` y su configuración.
//!
//! Todo secreto llega por **archivo** (Docker secret / Kubernetes secret);
//! las variables de entorno solo traen rutas y parámetros no secretos.
//!
//! | Variable | Uso |
//! | --- | --- |
//! | `FE_PG_HOST`, `FE_PG_PUERTO`, `FE_PG_BASE`, `FE_PG_USUARIO` | Postgres (rol `fe_api`) |
//! | `FE_PG_CLAVE_ARCHIVO` | contraseña del rol |
//! | `FE_PG_SSLMODE` (`disable`/`require`/`verify-full` por defecto), `FE_PG_CA_ARCHIVO` | TLS |
//! | `FE_PG_POOL_MAX` (16) | pool de **emisión** |
//! | `FE_PG_POOL_MIN` (la mitad de `FE_PG_POOL_MAX`) | conexiones de emisión que se mantienen abiertas |
//! | `FE_PG_POOL_LECTURAS_MAX` (4) | pool aparte para lecturas, idempotencia, `/ready` y métricas |
//! | `FE_API_EMISIONES_MAX` (`FE_PG_POOL_MAX` − 2), `FE_API_EMISIONES_ESPERA_MS` (2000) | emisiones concurrentes (menor que el pool) y espera por un turno antes de 503 |
//! | `FE_S3_ENDPOINT`, `FE_S3_BUCKET`, `FE_S3_REGION`, `FE_S3_PERMITIR_HTTP` | MinIO / S3 |
//! | `FE_S3_ACCESS_KEY_ARCHIVO`, `FE_S3_SECRET_KEY_ARCHIVO` | credenciales del almacén |
//! | `FE_S3_CA_ARCHIVO` | CA propia de MinIO (PEM); con ella solo se confía en esa CA |
//! | `FE_API_CLAVES_ARCHIVO` | clientes de la API (hashes, ver [`crate::autenticacion`]) |
//! | `FE_PII_CLAVE_ARCHIVO` | llave maestra de cifrado de PII (64 hex) |
//! | `FE_FIRMA` | `ninguno` (los POST responden 503), `p12` o `vault` |
//! | `FE_FIRMA_P12_ARCHIVO`, `FE_FIRMA_P12_CLAVE_ARCHIVO` | `.p12` local (solo desarrollo) |
//! | `FE_FIRMA_VAULT_URL`, `_MONTAJE`, `_LLAVE`, `_VERSION`, `_TOKEN_ARCHIVO`, `_CADENA_ARCHIVO`, `_CA_ARCHIVO`, `_PERMITIR_HTTP` | Vault Transit |
//! | `FE_SECRETOS` | `ninguno`, `archivos` (`FE_SECRETOS_DIR`) o `vault` |
//! | `FE_SECRETOS_VAULT_URL`, `_MONTAJE`, `_RUTA`, `_TOKEN_ARCHIVO`, `_CA_ARCHIVO`, `_PERMITIR_HTTP` | Vault KV v2 |
//! | `FE_IDEMPOTENCIA_TTL_SECS` | vigencia de una `Idempotency-Key` (86400) |
//! | `FE_API_RATE_RPS`, `FE_API_RATE_RAFAGA` | límite por cliente (20/s, ráfaga 40) |
//! | `FE_ALMACEN_TIMEOUT_SECS` | timeout de cada escritura en el almacén (5) |
//! | `FE_RECEPCION_RAICES_ARCHIVO`, `FE_RECEPCION_INTERMEDIOS_ARCHIVO`, `FE_RECEPCION_CRL_ARCHIVO` | anclas (PEM) para verificar la firma de lo recibido en el buzón; sin raíces el buzón responde 503 |
//! | `FE_RECEPCION_SIN_CRL` | `1`: no exigir CRL (solo desarrollo: con él el buzón responde 503 a los emisores en producción, ambiente `1`) |
//! | `FE_RECEPCION_RECARGA_SECS` | relectura de los archivos de anclas y CRL (3600); también se releen en cuanto vence el `nextUpdate` de una CRL |
//! | `FE_RADIAN_DIAS_HABILES` (3), `FE_RADIAN_FESTIVOS_EXTRA` (`AAAA-MM-DD,…`) | plazos RADIAN |
//! | `FE_CONTINGENCIA_NITS` (`nit,…`) | contingencia tipo 03 forzada por configuración para esos emisores ([`crate::contingencia`]) |
//!
//! `FE_FIRMA=carga` (solo en binarios compilados con la feature `carga`,
//! que la imagen de producción no trae): firma con la PKI de prueba en
//! memoria para la prueba de carga (`deploy/carga/`); la emisión se niega
//! a los emisores con ambiente de producción.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use fe_crypto::firmador::{ConfigVault, FirmadorP12Local, FirmadorVaultTransit};
use fe_crypto::{AnclaConfianza, CadenaCertificados, Certificado, Crl, Signer};
use fe_domain::radian::Plazos;
use fe_store::almacen::{AlmacenObjetos, AlmacenS3, ConfigS3};
use fe_store::pii::ClavePii;
use fe_store::{ConfigPg, ModoSsl, Store};
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use crate::autenticacion::ClavesApi;
use crate::limite::LimitadorTasa;
use crate::secretos::ProveedorSecretos;

/// Tamaño máximo de un archivo de secreto.
const MAX_SECRETO: u64 = 16 * 1024;

/// Lee un archivo de secreto (recortado, borrado de memoria al soltarlo).
///
/// # Errors
/// Mensaje con la variable, sin el contenido.
pub fn leer_secreto(ruta: &Path) -> Result<SecretString, String> {
    let meta = std::fs::metadata(ruta).map_err(|_| "no se pudo leer un archivo de secreto")?;
    if meta.len() > MAX_SECRETO {
        return Err("archivo de secreto demasiado grande".into());
    }
    let t = Zeroizing::new(
        std::fs::read_to_string(ruta).map_err(|_| "no se pudo leer un archivo de secreto")?,
    );
    let v = t.trim();
    if v.is_empty() {
        return Err("archivo de secreto vacío".into());
    }
    Ok(SecretString::from(v))
}

/// Servicios de los endpoints `/v1`. `Debug` sin secretos.
pub struct Servicios {
    /// Pool de **emisión** (rol `fe_api`): cada emisión retiene una
    /// conexión durante la firma y la subida al almacén.
    pub store: Store,
    /// Pool aparte, pequeño, para lecturas (consultas, idempotencia,
    /// `/ready`, métricas): sigue respondiendo con las emisiones saturadas.
    pub lecturas: Store,
    /// Emisiones concurrentes (menor que el pool de emisión).
    pub emisiones: Arc<Semaphore>,
    /// Espera máxima por un turno de emisión antes de responder 503.
    pub espera_emision: Duration,
    /// Almacén de objetos.
    pub almacen: Arc<dyn AlmacenObjetos>,
    /// Firmador (`None`: los POST responden 503).
    pub firmador: Option<Arc<dyn Signer>>,
    /// Secretos de emisión por referencia.
    pub secretos: Arc<dyn ProveedorSecretos>,
    /// Clientes de la API.
    pub claves: ClavesApi,
    /// Cifrado de PII.
    pub pii: Arc<ClavePii>,
    /// Límite por cliente autenticado.
    pub limitador: LimitadorTasa,
    /// Límite por IP para peticiones sin credencial válida.
    pub limitador_anonimo: LimitadorTasa,
    /// Vigencia de las llaves de idempotencia.
    pub vigencia_idempotencia: Duration,
    /// Timeout de cada operación del almacén.
    pub timeout_almacen: Duration,
    /// Anclas para la firma de los documentos y eventos recibidos
    /// (`None`: el buzón responde 503).
    pub anclas_recepcion: Option<Arc<AnclasRecepcion>>,
    /// Plazos RADIAN (días hábiles y festivos).
    pub plazos: Plazos,
    /// NIT de los emisores en contingencia forzada por configuración
    /// (`FE_CONTINGENCIA_NITS`, ver [`crate::contingencia`]).
    pub contingencia_forzada: std::collections::HashSet<String>,
    /// `true` con `FE_FIRMA=carga` (PKI de prueba en memoria; solo con la
    /// feature `carga`): la emisión se niega para emisores en producción.
    pub firma_de_carga: bool,
}

impl std::fmt::Debug for Servicios {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Servicios")
            .field("store", &self.store)
            .field("lecturas", &self.lecturas)
            .field("emisiones", &self.emisiones.available_permits())
            .field("firmador", &self.firmador.is_some())
            .field("claves", &self.claves)
            .field("vigencia_idempotencia", &self.vigencia_idempotencia)
            .finish_non_exhaustive()
    }
}

fn requerida<F: Fn(&str) -> Option<String>>(b: &F, k: &'static str) -> Result<String, String> {
    b(k).filter(|v| !v.is_empty())
        .ok_or_else(|| format!("falta {k}"))
}

fn numero<F: Fn(&str) -> Option<String>, T: std::str::FromStr>(
    b: &F,
    k: &'static str,
    defecto: T,
) -> Result<T, String> {
    match b(k) {
        None => Ok(defecto),
        Some(v) => v.parse().map_err(|_| format!("{k} no es un número válido")),
    }
}

fn booleano<F: Fn(&str) -> Option<String>>(b: &F, k: &'static str) -> bool {
    matches!(b(k).as_deref(), Some("1" | "true" | "si" | "sí"))
}

fn archivo<F: Fn(&str) -> Option<String>>(b: &F, k: &'static str) -> Result<SecretString, String> {
    leer_secreto(Path::new(&requerida(b, k)?)).map_err(|e| format!("{k}: {e}"))
}

/// Configuración de Postgres del rol app desde variables.
///
/// # Errors
/// Mensaje sin secretos.
pub fn config_pg<F: Fn(&str) -> Option<String>>(
    b: &F,
    usuario_var: &'static str,
    usuario_defecto: &str,
    clave_var: &'static str,
) -> Result<ConfigPg, String> {
    let mut c = ConfigPg::nueva(
        &requerida(b, "FE_PG_HOST")?,
        &b("FE_PG_BASE").unwrap_or_else(|| "facturacion".into()),
        &b(usuario_var).unwrap_or_else(|| usuario_defecto.to_owned()),
        Some(archivo(b, clave_var)?),
    );
    c.puerto = numero(b, "FE_PG_PUERTO", 5432)?;
    c.pool_max = numero(b, "FE_PG_POOL_MAX", 16)?;
    // Por defecto `verify-full` (producción); `disable` solo explícito, en
    // la red interna de desarrollo.
    if let Some(m) = b("FE_PG_SSLMODE") {
        c.ssl = ModoSsl::desde_texto(&m).map_err(|e| e.to_string())?;
    }
    c.ca = b("FE_PG_CA_ARCHIVO").map(PathBuf::from);
    c.aplicacion = "fe-api".into();
    Ok(c)
}

fn firmador<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Option<Arc<dyn Signer>>, String> {
    match b("FE_FIRMA").as_deref().unwrap_or("ninguno") {
        "ninguno" => Ok(None),
        "p12" => {
            let ruta = requerida(b, "FE_FIRMA_P12_ARCHIVO")?;
            let clave = archivo(b, "FE_FIRMA_P12_CLAVE_ARCHIVO")?;
            let f = FirmadorP12Local::abrir(Path::new(&ruta), &clave)
                .map_err(|e| format!("firmador .p12: {e}"))?;
            Ok(Some(Arc::new(f)))
        }
        "vault" => {
            let pem = std::fs::read_to_string(requerida(b, "FE_FIRMA_VAULT_CADENA_ARCHIVO")?)
                .map_err(|_| "no se pudo leer la cadena de certificados")?;
            let certs = Certificado::desde_pem(&pem).map_err(|e| format!("cadena: {e}"))?;
            let cadena = CadenaCertificados::nueva(certs).map_err(|e| format!("cadena: {e}"))?;
            let config = ConfigVault {
                url: requerida(b, "FE_FIRMA_VAULT_URL")?,
                montaje: b("FE_FIRMA_VAULT_MONTAJE").unwrap_or_else(|| "transit".into()),
                llave: requerida(b, "FE_FIRMA_VAULT_LLAVE")?,
                version_llave: numero(b, "FE_FIRMA_VAULT_VERSION", 1)?,
                token_archivo: PathBuf::from(requerida(b, "FE_FIRMA_VAULT_TOKEN_ARCHIVO")?),
                anclas_tls: match b("FE_FIRMA_VAULT_CA_ARCHIVO").filter(|v| !v.is_empty()) {
                    Some(r) => Certificado::desde_pem(
                        &std::fs::read_to_string(r)
                            .map_err(|_| "no se pudo leer FE_FIRMA_VAULT_CA_ARCHIVO")?,
                    )
                    .map_err(|e| format!("CA de Vault: {e}"))?,
                    None => Vec::new(),
                },
                timeout: Duration::from_secs(5),
                permitir_http: booleano(b, "FE_FIRMA_VAULT_PERMITIR_HTTP"),
            };
            let f = FirmadorVaultTransit::nuevo(config, cadena)
                .map_err(|e| format!("firmador Vault: {e}"))?;
            Ok(Some(Arc::new(f)))
        }
        #[cfg(feature = "carga")]
        "carga" => {
            tracing::warn!(
                codigo = "firma_de_carga",
                "FE_FIRMA=carga: PKI de PRUEBA en memoria (solo prueba de carga; emisores de producción rechazados)"
            );
            let pki = fe_crypto::pruebas::PkiPruebas::global();
            let f = pki
                .firmador(&pki.vigente)
                .map_err(|e| format!("firmador de carga: {e}"))?;
            // La PKI de prueba se genera al arrancar: su parte PÚBLICA (raíz,
            // subordinada y CRL) se publica para que el simulador DIAN del
            // worker confíe en estas firmas (`FE_SIMULADOR_ANCLA_DIR`).
            if let Some(dir) = b("FE_CARGA_ANCLA_DIR").filter(|d| !d.is_empty()) {
                let dir = std::path::Path::new(&dir);
                for (nombre, pem) in [
                    ("raiz.pem", &pki.raiz_pem),
                    ("subordinada.pem", &pki.subordinada_pem),
                    ("crl.pem", &pki.crl_pem),
                ] {
                    std::fs::write(dir.join(nombre), pem)
                        .map_err(|_| "FE_CARGA_ANCLA_DIR: no se pudo escribir")?;
                }
            }
            Ok(Some(Arc::new(f)))
        }
        _ => Err("FE_FIRMA debe ser ninguno, p12 o vault".into()),
    }
}

/// NIT de `FE_CONTINGENCIA_NITS` (separados por comas).
///
/// # Errors
/// Mensaje si algún NIT no tiene 5 a 15 dígitos.
pub fn nits_contingencia(v: Option<&str>) -> Result<std::collections::HashSet<String>, String> {
    let mut out = std::collections::HashSet::new();
    for n in v
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
    {
        if !(5..=15).contains(&n.len()) || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err("FE_CONTINGENCIA_NITS: NIT inválido".into());
        }
        out.insert(n.to_owned());
    }
    Ok(out)
}

/// Archivos de las anclas del buzón.
#[derive(Debug, Clone)]
struct ArchivosAnclas {
    raices: String,
    intermedios: Option<String>,
    crl: Option<String>,
    sin_crl: bool,
}

/// Lee y arma las anclas (bloqueante: archivos pequeños, se llama en
/// `spawn_blocking` o al arrancar).
fn leer_anclas(a: &ArchivosAnclas) -> Result<AnclaConfianza, String> {
    let leer = |r: &str| std::fs::read_to_string(r).map_err(|_| format!("no se pudo leer {r}"));
    let raices = Certificado::desde_pem(&leer(&a.raices)?).map_err(|e| format!("raíces: {e}"))?;
    let intermedios = match &a.intermedios {
        Some(r) => Certificado::desde_pem(&leer(r)?).map_err(|e| format!("intermedios: {e}"))?,
        None => Vec::new(),
    };
    match &a.crl {
        Some(r) => Ok(AnclaConfianza::nueva(
            raices,
            intermedios,
            Crl::desde_pem(&leer(r)?).map_err(|e| format!("CRL: {e}"))?,
        )),
        None if a.sin_crl => Ok(AnclaConfianza::sin_crl_solo_desarrollo(raices, intermedios)),
        None => {
            Err("falta FE_RECEPCION_CRL_ARCHIVO (o FE_RECEPCION_SIN_CRL=1 en desarrollo)".into())
        }
    }
}

/// `nextUpdate` más próximo de las CRL.
fn proximo_vencimiento(a: &AnclaConfianza) -> Option<time::OffsetDateTime> {
    a.crls.iter().filter_map(Crl::siguiente_actualizacion).min()
}

struct AnclasCargadas {
    ancla: Arc<AnclaConfianza>,
    cargada: std::time::Instant,
    vence: Option<time::OffsetDateTime>,
}

/// Anclas del buzón con recarga: se releen los archivos cada
/// `FE_RECEPCION_RECARGA_SECS` y en cuanto vence el `nextUpdate` de alguna
/// CRL (un proceso de despliegue deja la CRL nueva en el mismo archivo).
/// Si la relectura falla se conserva la versión anterior (con su CRL: si
/// ya venció, [`AnclaConfianza`] rechaza las firmas por no tener una CRL
/// vigente, es decir, falla cerrado).
pub struct AnclasRecepcion {
    archivos: Option<ArchivosAnclas>,
    recarga: Duration,
    estado: std::sync::RwLock<AnclasCargadas>,
}

impl std::fmt::Debug for AnclasRecepcion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnclasRecepcion")
            .field("recarga", &self.recarga)
            .finish_non_exhaustive()
    }
}

impl AnclasRecepcion {
    /// Anclas fijas (pruebas; sin recarga).
    #[must_use]
    pub fn fijas(ancla: AnclaConfianza) -> Self {
        Self {
            archivos: None,
            recarga: Duration::MAX,
            estado: std::sync::RwLock::new(AnclasCargadas {
                ancla: Arc::new(ancla),
                cargada: std::time::Instant::now(),
                vence: None,
            }),
        }
    }

    /// `nextUpdate` más próximo de las CRL cargadas (diagnóstico).
    #[must_use]
    pub fn proxima_actualizacion(&self) -> Option<time::OffsetDateTime> {
        self.estado
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .vence
    }

    /// Anclas vigentes (relee los archivos si toca).
    pub async fn actual(&self) -> Arc<AnclaConfianza> {
        let (ancla, toca) = {
            let e = self
                .estado
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let vencida = e
                .vence
                .is_some_and(|v| time::OffsetDateTime::now_utc() >= v);
            (
                Arc::clone(&e.ancla),
                self.archivos.is_some() && (vencida || e.cargada.elapsed() >= self.recarga),
            )
        };
        if !toca {
            return ancla;
        }
        let Some(archivos) = self.archivos.clone() else {
            return ancla;
        };
        match tokio::task::spawn_blocking(move || leer_anclas(&archivos)).await {
            Ok(Ok(nueva)) => {
                let vence = proximo_vencimiento(&nueva);
                let nueva = Arc::new(nueva);
                let mut e = self
                    .estado
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *e = AnclasCargadas {
                    ancla: Arc::clone(&nueva),
                    cargada: std::time::Instant::now(),
                    vence,
                };
                tracing::info!(estado = "recargadas", "anclas y CRL del buzón releídas");
                nueva
            }
            Ok(Err(x)) => {
                tracing::warn!(error = %x, codigo = "anclas_recarga", "no se pudieron releer las anclas del buzón; se conservan las anteriores");
                let mut e = self
                    .estado
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // Reintento en un minuto, no en cada petición.
                e.cargada = std::time::Instant::now()
                    .checked_sub(self.recarga.saturating_sub(Duration::from_secs(60)))
                    .unwrap_or_else(std::time::Instant::now);
                e.vence = None;
                ancla
            }
            Err(_) => ancla,
        }
    }
}

/// Anclas del buzón desde variables (ver la tabla del módulo).
///
/// # Errors
/// Mensaje sin secretos.
pub fn anclas_recepcion<F: Fn(&str) -> Option<String>>(
    b: &F,
) -> Result<Option<Arc<AnclasRecepcion>>, String> {
    let Some(raices) = b("FE_RECEPCION_RAICES_ARCHIVO").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let archivos = ArchivosAnclas {
        raices,
        intermedios: b("FE_RECEPCION_INTERMEDIOS_ARCHIVO").filter(|v| !v.is_empty()),
        crl: b("FE_RECEPCION_CRL_ARCHIVO").filter(|v| !v.is_empty()),
        sin_crl: booleano(b, "FE_RECEPCION_SIN_CRL"),
    };
    let ancla = leer_anclas(&archivos)?;
    if !ancla.exige_crl() {
        tracing::warn!(
            codigo = "buzon_sin_crl",
            "buzón sin CRL (FE_RECEPCION_SIN_CRL=1): solo desarrollo; los emisores en producción reciben 503"
        );
    }
    let vence = proximo_vencimiento(&ancla);
    Ok(Some(Arc::new(AnclasRecepcion {
        archivos: Some(archivos),
        recarga: Duration::from_secs(numero(b, "FE_RECEPCION_RECARGA_SECS", 3600u64)?.max(1)),
        estado: std::sync::RwLock::new(AnclasCargadas {
            ancla: Arc::new(ancla),
            cargada: std::time::Instant::now(),
            vence,
        }),
    })))
}

impl Servicios {
    /// `true` si el entorno configura la base (sin `FE_PG_HOST` el proceso
    /// solo sirve `/health` y `/ready`).
    pub fn configurado<F: Fn(&str) -> Option<String>>(b: &F) -> bool {
        b("FE_PG_HOST").is_some_and(|v| !v.is_empty())
    }

    /// Construye los servicios desde variables (sin conectar a la base: el
    /// pool es perezoso y `/ready` refleja su estado).
    ///
    /// # Errors
    /// Mensaje sin secretos.
    pub fn desde<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Self, String> {
        let mut pg = config_pg(
            b,
            "FE_PG_USUARIO",
            fe_store::bootstrap::ROL_API,
            "FE_PG_CLAVE_ARCHIVO",
        )?;
        let lecturas = ConfigPg {
            pool_max: numero(b, "FE_PG_POOL_LECTURAS_MAX", 4u32)?.max(1),
            aplicacion: "fe-api-lecturas".into(),
            ..pg.clone()
        };
        pg.pool_min = numero(b, "FE_PG_POOL_MIN", pg.pool_max / 2)?.min(pg.pool_max);
        let max_emisiones = numero(
            b,
            "FE_API_EMISIONES_MAX",
            usize::try_from(pg.pool_max.saturating_sub(2).max(1)).unwrap_or(1),
        )?;
        if max_emisiones == 0
            || u64::try_from(max_emisiones).unwrap_or(u64::MAX) >= u64::from(pg.pool_max)
        {
            return Err(
                "FE_API_EMISIONES_MAX debe ser mayor que 0 y menor que FE_PG_POOL_MAX".into(),
            );
        }
        let s3 = ConfigS3 {
            endpoint: requerida(b, "FE_S3_ENDPOINT")?,
            bucket: requerida(b, "FE_S3_BUCKET")?,
            region: b("FE_S3_REGION").unwrap_or_else(|| "us-east-1".into()),
            access_key: archivo(b, "FE_S3_ACCESS_KEY_ARCHIVO")?,
            secret_key: archivo(b, "FE_S3_SECRET_KEY_ARCHIVO")?,
            permitir_http: booleano(b, "FE_S3_PERMITIR_HTTP"),
            timeout: Duration::from_secs(numero(b, "FE_ALMACEN_TIMEOUT_SECS", 5)?),
            ca_pem: match b("FE_S3_CA_ARCHIVO").filter(|v| !v.is_empty()) {
                Some(r) => Some(std::fs::read(r).map_err(|_| "no se pudo leer FE_S3_CA_ARCHIVO")?),
                None => None,
            },
        };
        let almacen = AlmacenS3::nuevo(&s3).map_err(|e| e.to_string())?;
        let claves = ClavesApi::leer(Path::new(&requerida(b, "FE_API_CLAVES_ARCHIVO")?))?;
        let pii = ClavePii::desde_hex(1, &archivo(b, "FE_PII_CLAVE_ARCHIVO")?)
            .map_err(|e| e.to_string())?;
        let rps = numero(b, "FE_API_RATE_RPS", 20u32)?;
        let rafaga = numero(b, "FE_API_RATE_RAFAGA", 40u32)?;
        Ok(Self {
            store: Store::nuevo(pg.pool_perezoso()),
            lecturas: Store::nuevo(lecturas.pool_perezoso()),
            emisiones: Arc::new(Semaphore::new(max_emisiones)),
            espera_emision: Duration::from_millis(numero(b, "FE_API_EMISIONES_ESPERA_MS", 2000)?),
            almacen: Arc::new(almacen),
            firmador: firmador(b)?,
            secretos: fe_dian::proveedor::desde_variables(b)?,
            claves,
            pii: Arc::new(pii),
            limitador: LimitadorTasa::nuevo(rps, rafaga),
            // Por IP de origen, con tope de llaves (falla cerrado al llenarse).
            limitador_anonimo: LimitadorTasa::con_tope(1, 10, 4096),
            vigencia_idempotencia: Duration::from_secs(numero(
                b,
                "FE_IDEMPOTENCIA_TTL_SECS",
                86_400,
            )?),
            timeout_almacen: s3.timeout,
            anclas_recepcion: anclas_recepcion(b)?,
            plazos: Plazos::desde_texto(
                b("FE_RADIAN_DIAS_HABILES").as_deref(),
                b("FE_RADIAN_FESTIVOS_EXTRA").as_deref(),
            )?,
            contingencia_forzada: nits_contingencia(b("FE_CONTINGENCIA_NITS").as_deref())?,
            firma_de_carga: b("FE_FIRMA").as_deref() == Some("carga"),
        })
    }
}

/// Configuración del comando `--migrar`: administrador, migrador y
/// contraseñas de los roles.
pub struct ConfigMigracion {
    /// Superusuario o rol con `CREATEROLE` (solo para `preparar_roles`).
    pub admin: ConfigPg,
    /// Rol migrador.
    pub migrador: ConfigPg,
    /// Contraseña del rol migrador.
    pub clave_migrador: SecretString,
    /// Contraseña del rol `fe_api`.
    pub clave_api: SecretString,
    /// Contraseña del rol `fe_worker`.
    pub clave_worker: SecretString,
    /// Contraseña del rol `fe_respaldo` (opcional).
    pub clave_respaldo: Option<SecretString>,
}

impl ConfigMigracion {
    /// Desde variables: `FE_PG_ADMIN_USUARIO` / `FE_PG_ADMIN_CLAVE_ARCHIVO`,
    /// `FE_PG_MIGRADOR_CLAVE_ARCHIVO`, `FE_PG_API_CLAVE_ARCHIVO`,
    /// `FE_PG_WORKER_CLAVE_ARCHIVO`, `FE_PG_RESPALDO_CLAVE_ARCHIVO`
    /// (opcional) y las comunes `FE_PG_*`.
    ///
    /// # Errors
    /// Mensaje sin secretos.
    pub fn desde<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Self, String> {
        let admin = config_pg(
            b,
            "FE_PG_ADMIN_USUARIO",
            "postgres",
            "FE_PG_ADMIN_CLAVE_ARCHIVO",
        )?;
        let clave_migrador = archivo(b, "FE_PG_MIGRADOR_CLAVE_ARCHIVO")?;
        let clave_api = archivo(b, "FE_PG_API_CLAVE_ARCHIVO")?;
        let clave_worker = archivo(b, "FE_PG_WORKER_CLAVE_ARCHIVO")?;
        let clave_respaldo = b("FE_PG_RESPALDO_CLAVE_ARCHIVO")
            .is_some()
            .then(|| archivo(b, "FE_PG_RESPALDO_CLAVE_ARCHIVO"))
            .transpose()?;
        let migrador = ConfigPg {
            usuario: fe_store::bootstrap::ROL_MIGRADOR.into(),
            clave: Some(SecretString::from(clave_migrador.expose_secret())),
            aplicacion: "fe-migrar".into(),
            ..admin.clone()
        };
        Ok(Self {
            admin,
            migrador,
            clave_migrador,
            clave_api,
            clave_worker,
            clave_respaldo,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sin_base_no_configurado() {
        assert!(!Servicios::configurado(&|_| None));
        assert!(Servicios::configurado(
            &|k| (k == "FE_PG_HOST").then(|| "pg".into())
        ));
    }

    #[test]
    fn errores_sin_secretos() {
        let e = Servicios::desde(&|k| match k {
            "FE_PG_HOST" => Some("pg".into()),
            "FE_PG_CLAVE_ARCHIVO" => Some("/no/existe".into()),
            _ => None,
        })
        .err()
        .unwrap_or_default();
        assert!(e.contains("FE_PG_CLAVE_ARCHIVO"), "{e}");
        assert!(Servicios::desde(&|_| None).is_err());
    }

    #[test]
    fn firma_desconocida() {
        assert!(firmador(&|k| (k == "FE_FIRMA").then(|| "hsm".into())).is_err());
        assert!(firmador(&|_| None).is_ok_and(|f| f.is_none()));
    }
}

#[cfg(test)]
mod pruebas_anclas {
    use super::*;
    use fe_crypto::pruebas::PkiPruebas;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("fe-anclas-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap_or_default();
        d
    }

    /// Las anclas se releen al vencer el `nextUpdate` de una CRL (y cada
    /// `FE_RECEPCION_RECARGA_SECS`); sin CRL exige la bandera de desarrollo.
    #[tokio::test]
    async fn recarga_al_vencer_la_crl() {
        let pki = PkiPruebas::global();
        let d = dir();
        let ahora = time::OffsetDateTime::now_utc();
        let corta = pki
            .crl_subordinada(
                ahora - time::Duration::hours(1),
                ahora + time::Duration::seconds(1),
                &[],
            )
            .map(|c| c.pem())
            .unwrap_or_default();
        let crl_raiz = pki.crl_raiz.pem();
        for (n, c) in [
            ("raices.pem", pki.raiz_pem.clone()),
            ("intermedios.pem", pki.subordinada_pem.clone()),
            ("crl.pem", format!("{corta}{crl_raiz}")),
        ] {
            std::fs::write(d.join(n), c).unwrap_or_default();
        }
        let ruta = |n: &str| d.join(n).to_string_lossy().into_owned();
        let vars = |k: &str| match k {
            "FE_RECEPCION_RAICES_ARCHIVO" => Some(ruta("raices.pem")),
            "FE_RECEPCION_INTERMEDIOS_ARCHIVO" => Some(ruta("intermedios.pem")),
            "FE_RECEPCION_CRL_ARCHIVO" => Some(ruta("crl.pem")),
            _ => None,
        };
        let a = anclas_recepcion(&vars).ok().flatten();
        assert!(a.is_some());
        let Some(a) = a else { return };
        assert!(a.actual().await.exige_crl());
        let v1 = a.proxima_actualizacion();
        assert!(v1.is_some_and(|v| v <= ahora + time::Duration::seconds(2)));
        // El despliegue deja la CRL nueva en el mismo archivo.
        std::fs::write(d.join("crl.pem"), &pki.crl_pem).unwrap_or_default();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ = a.actual().await;
        let v2 = a.proxima_actualizacion();
        assert!(v2 > v1, "{v1:?} -> {v2:?}");
        // Sin CRL: error salvo la bandera de desarrollo.
        let sin = |k: &str| match k {
            "FE_RECEPCION_RAICES_ARCHIVO" => Some(ruta("raices.pem")),
            _ => None,
        };
        assert!(anclas_recepcion(&sin).is_err());
        let dev = |k: &str| match k {
            "FE_RECEPCION_RAICES_ARCHIVO" => Some(ruta("raices.pem")),
            "FE_RECEPCION_SIN_CRL" => Some("1".to_owned()),
            _ => None,
        };
        let a = anclas_recepcion(&dev).ok().flatten();
        assert!(a.is_some_and(|a| a.proxima_actualizacion().is_none()));
        let _ = std::fs::remove_dir_all(&d);
    }
}
