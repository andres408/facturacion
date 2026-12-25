//! Configuración del worker desde variables de entorno.
//!
//! Todo secreto llega por **archivo** (Docker/Kubernetes secret); las
//! variables solo traen rutas y parámetros no secretos.
//!
//! | Variable | Uso |
//! | --- | --- |
//! | `FE_PG_HOST`, `FE_PG_PUERTO`, `FE_PG_BASE`, `FE_PG_USUARIO` (`fe_worker`), `FE_PG_CLAVE_ARCHIVO`, `FE_PG_SSLMODE`, `FE_PG_CA_ARCHIVO`, `FE_PG_POOL_MAX` (`2 × concurrencia + 2`) | Postgres como rol `fe_worker`; el pool debe alcanzar para cada evento en curso (su transacción **y** la renovación del lease a la vez) más el sondeo y `/metrics` |
//! | `FE_WORKER_ID` | prefijo del dueño de los leases; siempre se le agrega un sufijo aleatorio por proceso (dos réplicas con el mismo valor no comparten dueño: el fencing compara el dueño) |
//! | `FE_WORKER_TACITA_SECS` (300) | barrido de facturas con plazo de aceptación tácita vencido |
//! | `FE_WORKER_CONTINGENCIA_SECS` (30) | barrido de contingencia tipo 03: libera la transmisión de lo retenido en periodos restablecidos y actualiza las métricas `fe_contingencia_*` |
//! | `FE_CONTINGENCIA_AVISO_HORAS` (12) | un documento de contingencia sin validar cuenta como "por vencer" a menos de estas horas del límite legal (48 h desde el restablecimiento) |
//! | `FE_CONTINGENCIA_AUTO_MINUTOS` (vacío: **apagado**) | activa la contingencia de todos los emisores activos si el circuit breaker de la DIAN lleva estos minutos sin cerrarse. Solo si la causa probable es la conectividad del propio facturador: si la caída es de la DIAN, la norma (Res. 000227 num. 1.3) manda seguir facturando electrónicamente, que es lo que ya hace el outbox. El restablecimiento siempre es manual (`POST /v1/contingencia/restablecer`) |
//! | `FE_SECRETOS` y sus variables | como en `fe-api`: PIN y SoftwareID del emisor para firmar la `034` |
//! | `FE_RADIAN_DIAS_HABILES` (3), `FE_RADIAN_FESTIVOS_EXTRA` | plazos RADIAN (como en `fe-api`) |
//! | `FE_WORKER_CONCURRENCIA` (4) | eventos en paralelo |
//! | `FE_WORKER_SONDEO_MS` (1000) | espera entre sondeos del outbox vacío |
//! | `FE_WORKER_LEASE_SECS` (120) | lease de cada evento; se renueva cada tercio mientras se procesa (si el proceso muere, otro lo retoma al vencer) |
//! | `FE_WORKER_PURGA_SECS` (3600) | purga de llaves de idempotencia vencidas |
//! | `FE_WORKER_GRACIA_SECS` (25) | apagado: espera a las tareas en curso (menor que `stop_grace_period`) |
//! | `FE_WORKER_HTTP_BIND` (`0.0.0.0:9465`) | `/health` y `/metrics` (red interna, sin publicar) |
//! | `FE_DIAN` | `ninguno` (no procesa el outbox: purga, métricas y, con `FE_S3_ENDPOINT`, subida del XML), `habilitacion`, `produccion` o `url`; `simulador` solo con la feature `carga` ([`crate::carga`]) |
//! | `FE_DIAN_URL`, `FE_DIAN_AMBIENTE` (`1`/`2`) | con `FE_DIAN=url` |
//! | `FE_DIAN_CA_ARCHIVO` | anclas TLS de la DIAN (PEM); el almacén del sistema no se usa |
//! | `FE_DIAN_PPP` (`000`) | código del proveedor tecnológico en los nombres de archivo |
//! | `FE_FIRMA` (`p12`/`vault`) y sus variables | como en `fe-api` |
//! | `FE_S3_*`, `FE_PII_CLAVE_ARCHIVO` | como en `fe-api` |
//! | `FE_SMTP_HOST`, `FE_SMTP_PUERTO` (465), `FE_SMTP_TLS` (`implicito`/`starttls`/`ninguno`) | servidor de correo; `ninguno` solo fuera de producción |
//! | `FE_SMTP_CA_ARCHIVO`, `FE_SMTP_USUARIO_ARCHIVO`, `FE_SMTP_CLAVE_ARCHIVO` | CA del servidor y credenciales |
//! | `FE_SMTP_REMITENTE`, `FE_CORREO_DOMINIO`, `FE_CORREO_LINEA_NEGOCIO` | remitente, dominio del `Message-ID` y del `EHLO` (nombre DNS válido, se verifica al arrancar), línea de negocio del asunto |
//!
//! La leyenda del software en el PDF sale del XML (`sts:ProviderID`,
//! `sts:SoftwareID`): §5.8 no permite mostrar datos que no estén en él.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fe_crypto::firmador::{ConfigVault, FirmadorP12Local, FirmadorVaultTransit};
use fe_crypto::{CadenaCertificados, Certificado, Signer};
use fe_dian::{Ambiente, ClienteDian, ConfigCliente, Destino};
use fe_store::almacen::{AlmacenObjetos, AlmacenS3, ConfigS3};
use fe_store::pii::ClavePii;
use fe_store::{ConfigPg, ModoSsl};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::correo::{ConfigSmtp, MensajeroSmtp, ModoTls};
use crate::procesar::{Procesamiento, Reglas};

const MAX_SECRETO: u64 = 16 * 1024;

/// Lee un archivo de secreto (recortado; se borra de memoria al soltarlo).
///
/// # Errors
/// Mensaje sin el contenido.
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

fn requerida<F: Fn(&str) -> Option<String>>(b: &F, k: &'static str) -> Result<String, String> {
    b(k).filter(|v| !v.is_empty())
        .ok_or_else(|| format!("falta {k}"))
}

fn numero<F: Fn(&str) -> Option<String>, T: std::str::FromStr>(
    b: &F,
    k: &'static str,
    defecto: T,
) -> Result<T, String> {
    match b(k).filter(|v| !v.is_empty()) {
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

fn leer_archivo<F: Fn(&str) -> Option<String>>(
    b: &F,
    k: &'static str,
) -> Result<Option<Vec<u8>>, String> {
    match b(k).filter(|v| !v.is_empty()) {
        Some(r) => std::fs::read(r)
            .map(Some)
            .map_err(|_| format!("no se pudo leer {k}")),
        None => Ok(None),
    }
}

/// Parámetros del bucle.
#[derive(Debug, Clone)]
pub struct Parametros {
    /// Dueño de los leases.
    pub id_worker: String,
    /// Eventos en paralelo.
    pub concurrencia: usize,
    /// Espera entre sondeos del outbox vacío.
    pub sondeo: Duration,
    /// Lease de cada evento.
    pub lease: Duration,
    /// Intervalo de la purga de idempotencia.
    pub purga: Duration,
    /// Espera a las tareas en curso al apagar.
    pub gracia: Duration,
    /// Intervalo del barrido de la aceptación tácita.
    pub barrido_tacita: Duration,
    /// Intervalo del barrido de contingencia (liberar y métricas).
    pub barrido_contingencia: Duration,
    /// Margen de "por vencer" de los documentos de contingencia.
    pub aviso_contingencia: Duration,
    /// Activación automática de la contingencia tras este tiempo con el
    /// circuito de la DIAN sin cerrar (`None`: apagada, el defecto).
    pub contingencia_automatica: Option<Duration>,
    /// Subida diferida del XML firmado al almacén y su conciliación.
    pub subida: crate::subidas::ParametrosSubida,
}

impl Default for Parametros {
    fn default() -> Self {
        Self {
            id_worker: format!("fe-worker-{}", uuid::Uuid::new_v4().simple()),
            concurrencia: 4,
            sondeo: Duration::from_secs(1),
            lease: Duration::from_secs(120),
            purga: Duration::from_secs(3600),
            gracia: Duration::from_secs(25),
            barrido_tacita: Duration::from_secs(300),
            barrido_contingencia: Duration::from_secs(30),
            aviso_contingencia: Duration::from_secs(12 * 3600),
            contingencia_automatica: None,
            subida: crate::subidas::ParametrosSubida::default(),
        }
    }
}

/// Configuración completa del proceso. `Debug` sin secretos.
pub struct Config {
    /// Postgres (rol `fe_worker`).
    pub pg: ConfigPg,
    /// Bucle.
    pub parametros: Parametros,
    /// `/health` y `/metrics`.
    pub http: std::net::SocketAddr,
    /// Almacén de objetos (obligatorio con DIAN; sin ella, si hay
    /// `FE_S3_ENDPOINT`): subida diferida del XML.
    pub almacen: Option<Arc<dyn AlmacenObjetos>>,
    /// `None`: no procesa el outbox (`FE_DIAN=ninguno`).
    pub procesamiento: Option<ConfigProcesamiento>,
}

/// Dependencias del procesamiento de eventos.
pub struct ConfigProcesamiento {
    /// DIAN, firma y correo.
    pub procesamiento: Procesamiento,
    /// PII.
    pub pii: Arc<ClavePii>,
    /// Reglas.
    pub reglas: Reglas,
    /// Eventos RADIAN (secretos para la `034`, plazos).
    pub radian: crate::procesar::radian::ConfigRadian,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("pg", &self.pg)
            .field("parametros", &self.parametros)
            .field("http", &self.http)
            .field("procesamiento", &self.procesamiento.is_some())
            .finish()
    }
}

/// Dirección por defecto de `/health` y `/metrics`.
pub const HTTP_POR_DEFECTO: &str = "0.0.0.0:9465";

/// Dirección HTTP desde `FE_WORKER_HTTP_BIND`.
///
/// # Errors
/// Si no es `ip:puerto`.
pub fn direccion_http<F: Fn(&str) -> Option<String>>(
    b: &F,
) -> Result<std::net::SocketAddr, String> {
    b("FE_WORKER_HTTP_BIND")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| HTTP_POR_DEFECTO.into())
        .parse()
        .map_err(|_| "FE_WORKER_HTTP_BIND debe ser ip:puerto".to_owned())
}

/// Postgres del worker (también la usan los subcomandos de operador).
///
/// # Errors
/// Mensaje sin secretos.
pub fn config_pg<F: Fn(&str) -> Option<String>>(b: &F) -> Result<ConfigPg, String> {
    let concurrencia: u32 = numero(b, "FE_WORKER_CONCURRENCIA", 4u32)?.max(1);
    let minimo = concurrencia.saturating_mul(2).saturating_add(2);
    let pool_max = numero(b, "FE_PG_POOL_MAX", minimo)?;
    if pool_max < minimo {
        return Err(format!(
            "FE_PG_POOL_MAX debe ser al menos 2 × FE_WORKER_CONCURRENCIA + 2 = {minimo} (transacción y renovación del lease por evento)"
        ));
    }
    let mut c = ConfigPg::nueva(
        &requerida(b, "FE_PG_HOST")?,
        &b("FE_PG_BASE").unwrap_or_else(|| "facturacion".into()),
        &b("FE_PG_USUARIO").unwrap_or_else(|| fe_store::bootstrap::ROL_WORKER.to_owned()),
        Some(archivo(b, "FE_PG_CLAVE_ARCHIVO")?),
    );
    c.puerto = numero(b, "FE_PG_PUERTO", 5432)?;
    c.pool_max = pool_max;
    if let Some(m) = b("FE_PG_SSLMODE") {
        c.ssl = ModoSsl::desde_texto(&m).map_err(|e| e.to_string())?;
    }
    c.ca = b("FE_PG_CA_ARCHIVO").map(PathBuf::from);
    c.aplicacion = "fe-worker".into();
    Ok(c)
}

fn firmador<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Arc<dyn Signer>, String> {
    match b("FE_FIRMA").as_deref().unwrap_or("ninguno") {
        "p12" => {
            let ruta = requerida(b, "FE_FIRMA_P12_ARCHIVO")?;
            let clave = archivo(b, "FE_FIRMA_P12_CLAVE_ARCHIVO")?;
            let f = FirmadorP12Local::abrir(Path::new(&ruta), &clave)
                .map_err(|e| format!("firmador .p12: {e}"))?;
            Ok(Arc::new(f))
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
            Ok(Arc::new(f))
        }
        #[cfg(feature = "carga")]
        "carga" => {
            tracing::warn!(
                codigo = "firma_de_carga",
                "FE_FIRMA=carga: PKI de PRUEBA en memoria (solo prueba de carga)"
            );
            let pki = fe_crypto::pruebas::PkiPruebas::global();
            Ok(Arc::new(
                pki.firmador(&pki.vigente)
                    .map_err(|e| format!("firmador de carga: {e}"))?,
            ))
        }
        _ => Err("con FE_DIAN activo, FE_FIRMA debe ser p12 o vault".into()),
    }
}

fn destino<F: Fn(&str) -> Option<String>>(b: &F, modo: &str) -> Result<Destino, String> {
    match modo {
        "habilitacion" => Ok(Destino::habilitacion()),
        "produccion" => Ok(Destino::produccion()),
        "url" => {
            let ambiente = match requerida(b, "FE_DIAN_AMBIENTE")?.as_str() {
                "1" => Ambiente::Produccion,
                "2" => Ambiente::Pruebas,
                _ => return Err("FE_DIAN_AMBIENTE debe ser 1 o 2".into()),
            };
            Destino::nuevo(&requerida(b, "FE_DIAN_URL")?, ambiente).map_err(|e| e.to_string())
        }
        "simulador" => {
            Err("FE_DIAN=simulador solo en el binario de la prueba de carga (feature carga)".into())
        }
        _ => Err("FE_DIAN debe ser ninguno, habilitacion, produccion o url".into()),
    }
}

/// `FE_CORREO_DOMINIO`: dominio del `Message-ID` (`<id@dominio>`) y del
/// `EHLO`; debe ser un nombre DNS válido.
fn dominio_correo<F: Fn(&str) -> Option<String>>(b: &F) -> Result<String, String> {
    let d = requerida(b, "FE_CORREO_DOMINIO")?;
    if fe_domain::dominio_valido(&d) {
        Ok(d)
    } else {
        Err("FE_CORREO_DOMINIO no es un nombre de dominio válido".into())
    }
}

fn smtp<F: Fn(&str) -> Option<String>>(b: &F, produccion: bool) -> Result<ConfigSmtp, String> {
    let tls = match b("FE_SMTP_TLS").as_deref().unwrap_or("implicito") {
        "implicito" => ModoTls::Implicito,
        "starttls" => ModoTls::Starttls,
        "ninguno" if !produccion => ModoTls::SinTlsSoloDesarrollo,
        "ninguno" => return Err("FE_SMTP_TLS=ninguno no se permite en producción".into()),
        _ => return Err("FE_SMTP_TLS debe ser implicito, starttls o ninguno".into()),
    };
    let defecto = match tls {
        ModoTls::Implicito => 465,
        ModoTls::Starttls => 587,
        ModoTls::SinTlsSoloDesarrollo => 25,
    };
    let credenciales = match b("FE_SMTP_USUARIO_ARCHIVO").filter(|v| !v.is_empty()) {
        Some(_) => Some((
            archivo(b, "FE_SMTP_USUARIO_ARCHIVO")?,
            archivo(b, "FE_SMTP_CLAVE_ARCHIVO")?,
        )),
        None => None,
    };
    if credenciales.is_some() && tls == ModoTls::SinTlsSoloDesarrollo {
        return Err("credenciales SMTP sin TLS: no se envían en claro".into());
    }
    Ok(ConfigSmtp {
        host: requerida(b, "FE_SMTP_HOST")?,
        puerto: numero(b, "FE_SMTP_PUERTO", defecto)?,
        tls,
        ca_pem: leer_archivo(b, "FE_SMTP_CA_ARCHIVO")?,
        credenciales,
        remitente: requerida(b, "FE_SMTP_REMITENTE")?,
        hello: dominio_correo(b)?,
        timeout: Duration::from_secs(numero(b, "FE_SMTP_TIMEOUT_SECS", 30)?),
    })
}

/// `FE_WORKER_SUBIDA_*` y `FE_WORKER_LIBERAR_XML` (por defecto `1`: los
/// bytes del XML se borran de la base tras confirmar la subida; `0` los
/// conserva, a costa de espacio en Postgres).
fn subida<F: Fn(&str) -> Option<String>>(
    b: &F,
    base: &crate::subidas::ParametrosSubida,
) -> Result<crate::subidas::ParametrosSubida, String> {
    let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    Ok(crate::subidas::ParametrosSubida {
        intervalo: Duration::from_millis(
            numero(b, "FE_WORKER_SUBIDA_MS", ms(base.intervalo))?.max(10),
        ),
        lote: numero(b, "FE_WORKER_SUBIDA_LOTE", base.lote)?.clamp(1, 1000),
        paralelo: numero(b, "FE_WORKER_SUBIDA_PARALELO", base.paralelo)?.clamp(1, 64),
        atraso: Duration::from_secs(
            numero(b, "FE_WORKER_SUBIDA_ATRASO_MIN", base.atraso.as_secs() / 60)?.max(1) * 60,
        ),
        liberar: !matches!(
            b("FE_WORKER_LIBERAR_XML").as_deref(),
            Some("0" | "false" | "no")
        ),
        ..base.clone()
    })
}

/// Dueño de los leases: `prefijo-<aleatorio>` (el prefijo, de
/// `FE_WORKER_ID`, se recorta a 64 caracteres seguros). Siempre lleva el
/// sufijo aleatorio: dos procesos con la misma variable no comparten dueño.
#[must_use]
pub fn id_worker(prefijo: Option<&str>) -> String {
    let p: String = prefijo
        .unwrap_or("fe-worker")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    let p = if p.is_empty() { "fe-worker".into() } else { p };
    format!("{p}-{}", uuid::Uuid::new_v4().simple())
}

impl Config {
    /// Lee la configuración.
    ///
    /// # Errors
    /// Mensaje sin secretos.
    pub fn desde<F: Fn(&str) -> Option<String>>(b: &F) -> Result<Self, String> {
        Self::desde_con_dian(b, None)
    }

    /// Como [`Config::desde`], con el destino y las anclas TLS de la DIAN
    /// ya resueltos (`FE_DIAN=simulador` de la prueba de carga,
    /// [`crate::carga`]).
    ///
    /// # Errors
    /// Mensaje sin secretos.
    pub fn desde_con_dian<F: Fn(&str) -> Option<String>>(
        b: &F,
        dian: Option<(Destino, Vec<Certificado>)>,
    ) -> Result<Self, String> {
        let base = Parametros::default();
        let parametros = Parametros {
            id_worker: id_worker(b("FE_WORKER_ID").as_deref()),
            concurrencia: numero(b, "FE_WORKER_CONCURRENCIA", base.concurrencia)?.max(1),
            sondeo: Duration::from_millis(numero(b, "FE_WORKER_SONDEO_MS", 1000)?.max(10)),
            lease: Duration::from_secs(numero(b, "FE_WORKER_LEASE_SECS", 120)?.max(5)),
            purga: Duration::from_secs(numero(b, "FE_WORKER_PURGA_SECS", 3600)?.max(1)),
            gracia: Duration::from_secs(numero(b, "FE_WORKER_GRACIA_SECS", 25)?),
            barrido_tacita: Duration::from_secs(numero(b, "FE_WORKER_TACITA_SECS", 300)?.max(1)),
            barrido_contingencia: Duration::from_secs(
                numero(b, "FE_WORKER_CONTINGENCIA_SECS", 30)?.max(1),
            ),
            aviso_contingencia: Duration::from_secs(
                numero(b, "FE_CONTINGENCIA_AVISO_HORAS", 12u64)?.clamp(1, 47) * 3600,
            ),
            contingencia_automatica: match b("FE_CONTINGENCIA_AUTO_MINUTOS")
                .filter(|v| !v.trim().is_empty())
            {
                None => None,
                Some(_) => Some(Duration::from_secs(
                    numero(b, "FE_CONTINGENCIA_AUTO_MINUTOS", 0u64)?.max(1) * 60,
                )),
            },
            subida: subida(b, &base.subida)?,
        };
        let pg = config_pg(b)?;
        let http = direccion_http(b)?;
        let modo = b("FE_DIAN").unwrap_or_else(|| "ninguno".into());
        let procesamiento = if modo == "ninguno" {
            None
        } else {
            Some(Self::procesamiento(
                b,
                &modo,
                parametros.concurrencia,
                dian,
            )?)
        };
        // Sin DIAN también hay que subir lo que emita la API; el almacén
        // solo es opcional en ese modo.
        let almacen: Option<Arc<dyn AlmacenObjetos>> =
            if procesamiento.is_some() || b("FE_S3_ENDPOINT").is_some_and(|v| !v.is_empty()) {
                Some(Arc::new(Self::almacen(b)?))
            } else {
                None
            };
        Ok(Self {
            pg,
            parametros,
            http,
            almacen,
            procesamiento,
        })
    }

    fn almacen<F: Fn(&str) -> Option<String>>(b: &F) -> Result<AlmacenS3, String> {
        let s3 = ConfigS3 {
            endpoint: requerida(b, "FE_S3_ENDPOINT")?,
            bucket: requerida(b, "FE_S3_BUCKET")?,
            region: b("FE_S3_REGION").unwrap_or_else(|| "us-east-1".into()),
            access_key: archivo(b, "FE_S3_ACCESS_KEY_ARCHIVO")?,
            secret_key: archivo(b, "FE_S3_SECRET_KEY_ARCHIVO")?,
            permitir_http: booleano(b, "FE_S3_PERMITIR_HTTP"),
            timeout: Duration::from_secs(numero(b, "FE_ALMACEN_TIMEOUT_SECS", 10)?),
            ca_pem: leer_archivo(b, "FE_S3_CA_ARCHIVO")?,
        };
        AlmacenS3::nuevo(&s3).map_err(|e| e.to_string())
    }

    fn procesamiento<F: Fn(&str) -> Option<String>>(
        b: &F,
        modo: &str,
        concurrencia: usize,
        dian: Option<(Destino, Vec<Certificado>)>,
    ) -> Result<ConfigProcesamiento, String> {
        let (destino, anclas) = match dian {
            Some(d) => d,
            None => {
                let destino = destino(b, modo)?;
                let ca = String::from_utf8(
                    leer_archivo(b, "FE_DIAN_CA_ARCHIVO")?.ok_or("falta FE_DIAN_CA_ARCHIVO")?,
                )
                .map_err(|_| "FE_DIAN_CA_ARCHIVO no es PEM")?;
                let anclas =
                    Certificado::desde_pem(&ca).map_err(|e| format!("CA de la DIAN: {e}"))?;
                (destino, anclas)
            }
        };
        let produccion = destino.ambiente() == Ambiente::Produccion;
        let firmador = firmador(b)?;
        let mut cc = ConfigCliente::nueva(destino, anclas);
        cc.concurrencia = concurrencia.max(1);
        let dian = ClienteDian::nuevo(cc, Arc::clone(&firmador)).map_err(|e| e.to_string())?;
        let mensajero = MensajeroSmtp::nuevo(&smtp(b, produccion)?)?;
        let pii = ClavePii::desde_hex(1, &archivo(b, "FE_PII_CLAVE_ARCHIVO")?)
            .map_err(|e| e.to_string())?;
        let ppp = b("FE_DIAN_PPP").unwrap_or_else(|| "000".into());
        if ppp.len() != 3 || !ppp.bytes().all(|c| c.is_ascii_digit()) {
            return Err("FE_DIAN_PPP debe tener 3 dígitos".into());
        }
        let reglas = Reglas {
            ppp,
            dominio_correo: dominio_correo(b)?,
            linea_negocio: b("FE_CORREO_LINEA_NEGOCIO").filter(|v| !v.is_empty()),
            ..Reglas::default()
        };
        Ok(ConfigProcesamiento {
            procesamiento: Procesamiento {
                dian: Arc::new(dian),
                firmador,
                mensajero: Arc::new(mensajero),
            },
            pii: Arc::new(pii),
            reglas,
            radian: crate::procesar::radian::ConfigRadian {
                secretos: fe_dian::proveedor::desde_variables(b)?,
                plazos: fe_domain::radian::Plazos::desde_texto(
                    b("FE_RADIAN_DIAS_HABILES").as_deref(),
                    b("FE_RADIAN_FESTIVOS_EXTRA").as_deref(),
                )?,
                ..Default::default()
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errores_sin_secretos_y_modo_mantenimiento() {
        assert!(Config::desde(&|_| None).is_err());
        let e = Config::desde(&|k| match k {
            "FE_PG_HOST" => Some("pg".into()),
            "FE_PG_CLAVE_ARCHIVO" => Some("/no/existe".into()),
            _ => None,
        })
        .err()
        .unwrap_or_default();
        assert!(e.contains("FE_PG_CLAVE_ARCHIVO"), "{e}");
        assert!(direccion_http(&|_| None).is_ok());
        assert!(direccion_http(&|_| Some("x".into())).is_err());
    }

    #[test]
    fn smtp_sin_tls_solo_fuera_de_produccion() {
        let b = |k: &str| match k {
            "FE_SMTP_TLS" => Some("ninguno".into()),
            "FE_SMTP_HOST" => Some("mailpit".into()),
            "FE_SMTP_REMITENTE" => Some("fe@example.com".into()),
            "FE_CORREO_DOMINIO" => Some("fe.example.com".into()),
            _ => None,
        };
        assert!(smtp(&b, true).is_err());
        let c = smtp(&b, false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.puerto, 25);
        assert!(!format!("{c:?}").contains("clave"));
    }

    #[test]
    fn dominio_del_correo_y_pool() {
        assert!(dominio_correo(&|_| Some("fe-dev.invalid".into())).is_ok());
        for malo in ["", "localhost", "a b.com", "-x.com", "x..com"] {
            assert!(dominio_correo(&|_| Some(malo.into())).is_err(), "{malo}");
        }
        let pg = |pool: Option<&'static str>, conc: &'static str| {
            move |k: &str| match k {
                "FE_PG_HOST" => Some("pg".into()),
                "FE_PG_CLAVE_ARCHIVO" => Some("/no/existe".into()),
                "FE_PG_POOL_MAX" => pool.map(Into::into),
                "FE_WORKER_CONCURRENCIA" => Some(conc.into()),
                _ => None,
            }
        };
        // Pool corto para la concurrencia: error antes de leer secretos.
        let e = config_pg(&pg(Some("8"), "4")).err().unwrap_or_default();
        assert!(e.contains("FE_PG_POOL_MAX"), "{e}");
        let e = config_pg(&pg(None, "4")).err().unwrap_or_default();
        assert!(e.contains("FE_PG_CLAVE_ARCHIVO"), "{e}");
    }

    #[test]
    fn id_worker_siempre_con_sufijo() {
        let a = id_worker(Some("replica"));
        let b = id_worker(Some("replica"));
        assert_ne!(a, b);
        assert!(a.starts_with("replica-") && a.len() == "replica-".len() + 32);
        assert!(id_worker(None).starts_with("fe-worker-"));
        assert!(id_worker(Some("../ \n")).starts_with("..-"));
        assert!(id_worker(Some(&"x".repeat(500))).len() <= 64 + 33);
    }

    #[test]
    fn firma_requerida_con_dian() {
        assert!(firmador(&|_| None).is_err());
    }
}
