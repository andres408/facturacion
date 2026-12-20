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
//! | `FE_PG_POOL_LECTURAS_MAX` (4) | pool aparte para lecturas, idempotencia, `/ready` y métricas |
//! | `FE_API_EMISIONES_MAX` (`FE_PG_POOL_MAX` − 2), `FE_API_EMISIONES_ESPERA_MS` (2000) | emisiones concurrentes (menor que el pool) y espera por un turno antes de 503 |
//! | `FE_S3_ENDPOINT`, `FE_S3_BUCKET`, `FE_S3_REGION`, `FE_S3_PERMITIR_HTTP` | MinIO / S3 |
//! | `FE_S3_ACCESS_KEY_ARCHIVO`, `FE_S3_SECRET_KEY_ARCHIVO` | credenciales del almacén |
//! | `FE_S3_CA_ARCHIVO` | CA propia de MinIO (PEM); con ella solo se confía en esa CA |
//! | `FE_API_CLAVES_ARCHIVO` | clientes de la API (hashes, ver [`crate::autenticacion`]) |
//! | `FE_PII_CLAVE_ARCHIVO` | llave maestra de cifrado de PII (64 hex) |
//! | `FE_FIRMA` | `ninguno` (los POST responden 503), `p12` o `vault` |
//! | `FE_FIRMA_P12_ARCHIVO`, `FE_FIRMA_P12_CLAVE_ARCHIVO` | `.p12` local (solo desarrollo) |
//! | `FE_FIRMA_VAULT_URL`, `_MONTAJE`, `_LLAVE`, `_VERSION`, `_TOKEN_ARCHIVO`, `_CADENA_ARCHIVO`, `_PERMITIR_HTTP` | Vault Transit |
//! | `FE_SECRETOS` | `ninguno`, `archivos` (`FE_SECRETOS_DIR`) o `vault` |
//! | `FE_SECRETOS_VAULT_URL`, `_MONTAJE`, `_RUTA`, `_TOKEN_ARCHIVO`, `_CA_ARCHIVO`, `_PERMITIR_HTTP` | Vault KV v2 |
//! | `FE_IDEMPOTENCIA_TTL_SECS` | vigencia de una `Idempotency-Key` (86400) |
//! | `FE_API_RATE_RPS`, `FE_API_RATE_RAFAGA` | límite por cliente (20/s, ráfaga 40) |
//! | `FE_ALMACEN_TIMEOUT_SECS` | timeout de cada escritura en el almacén (5) |

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use fe_crypto::firmador::{ConfigVault, FirmadorP12Local, FirmadorVaultTransit};
use fe_crypto::{CadenaCertificados, Certificado, Signer};
use fe_dian::secretos::ConfigVaultKv;
use fe_store::almacen::{AlmacenObjetos, AlmacenS3, ConfigS3};
use fe_store::pii::ClavePii;
use fe_store::{ConfigPg, ModoSsl, Store};
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

use crate::autenticacion::ClavesApi;
use crate::limite::LimitadorTasa;
use crate::secretos::{ProveedorSecretos, SecretosArchivos, SecretosMemoria, SecretosVaultKv};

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
                token: archivo(b, "FE_FIRMA_VAULT_TOKEN_ARCHIVO")?,
                timeout: Duration::from_secs(5),
                permitir_http: booleano(b, "FE_FIRMA_VAULT_PERMITIR_HTTP"),
            };
            let f = FirmadorVaultTransit::nuevo(config, cadena)
                .map_err(|e| format!("firmador Vault: {e}"))?;
            Ok(Some(Arc::new(f)))
        }
        _ => Err("FE_FIRMA debe ser ninguno, p12 o vault".into()),
    }
}

fn secretos<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Arc<dyn ProveedorSecretos>, String> {
    match b("FE_SECRETOS").as_deref().unwrap_or("ninguno") {
        "ninguno" => Ok(Arc::new(SecretosMemoria::default())),
        "archivos" => Ok(Arc::new(SecretosArchivos::nueva(PathBuf::from(requerida(
            b,
            "FE_SECRETOS_DIR",
        )?)))),
        "vault" => {
            let anclas = match b("FE_SECRETOS_VAULT_CA_ARCHIVO") {
                Some(r) => Certificado::desde_pem(
                    &std::fs::read_to_string(r).map_err(|_| "no se pudo leer la CA de Vault")?,
                )
                .map_err(|e| format!("CA de Vault: {e}"))?,
                None => Vec::new(),
            };
            Ok(Arc::new(SecretosVaultKv {
                config: ConfigVaultKv {
                    url: requerida(b, "FE_SECRETOS_VAULT_URL")?,
                    montaje: b("FE_SECRETOS_VAULT_MONTAJE").unwrap_or_else(|| "secret".into()),
                    ruta: b("FE_SECRETOS_VAULT_RUTA").unwrap_or_else(|| "fe".into()),
                    token_archivo: PathBuf::from(requerida(b, "FE_SECRETOS_VAULT_TOKEN_ARCHIVO")?),
                    anclas_tls: anclas,
                    permitir_http: booleano(b, "FE_SECRETOS_VAULT_PERMITIR_HTTP"),
                    timeout: Duration::from_secs(5),
                },
            }))
        }
        _ => Err("FE_SECRETOS debe ser ninguno, archivos o vault".into()),
    }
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
        let pg = config_pg(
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
            secretos: secretos(b)?,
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
}

impl ConfigMigracion {
    /// Desde variables: `FE_PG_ADMIN_USUARIO` / `FE_PG_ADMIN_CLAVE_ARCHIVO`,
    /// `FE_PG_MIGRADOR_CLAVE_ARCHIVO`, `FE_PG_API_CLAVE_ARCHIVO`,
    /// `FE_PG_WORKER_CLAVE_ARCHIVO` y las
    /// comunes `FE_PG_*`.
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
