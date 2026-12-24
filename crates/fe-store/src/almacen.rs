//! Almacén de objetos (XML firmado, ApplicationResponse, AttachedDocument,
//! PDF) detrás de [`AlmacenObjetos`].
//!
//! - [`AlmacenS3`]: MinIO / S3 con un cliente mínimo propio (`reqwest` +
//!   rustls/aws-lc-rs y firma AWS SigV4 con `aws-lc-rs`). Solo hace dos
//!   operaciones: `PUT` condicional con `If-None-Match: *` (nunca sobrescribe
//!   una llave) y checksum `x-amz-checksum-sha256` (lo exige un bucket con
//!   Object Lock), y `GET`. La retención WORM la pone el bucket
//!   (`minio-init`). Se prefirió a `object_store` porque este arrastra
//!   `chrono` (RUSTSEC-2026-0543, sin mantenimiento) y un árbol grande de
//!   dependencias para dos llamadas HTTP.
//! - [`AlmacenMemoria`], para las pruebas.
//!
//! Los errores no incluyen el contenido, rutas firmadas ni credenciales.
//!
//! El XML firmado se sube después del `COMMIT` de la emisión
//! ([`crate::subidas`]) y no deja huérfanos. Los artefactos que genera el
//! worker (PDF, `AttachedDocument`, `ApplicationResponse`) sí se suben antes
//! de registrarse: si el proceso muere en medio, el reintento reutiliza el
//! objeto ya guardado.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use base64::Engine as _;
use reqwest::StatusCode;
use secrecy::{ExposeSecret as _, SecretString};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// Futuro en caja (el trait se usa como `dyn`).
pub type Futuro<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Tamaño máximo de un objeto leído (un XML de factura con muchas líneas
/// cabe con holgura; la DIAN limita el ZIP a 2 MB).
pub const MAX_OBJETO: usize = 32 * 1024 * 1024;

/// Error del almacén. Sin contenido ni credenciales.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorAlmacen {
    /// La llave ya existe con otro contenido (no se sobrescribe).
    #[error("el objeto ya existe")]
    YaExiste,
    /// No existe.
    #[error("objeto no encontrado")]
    NoEncontrado,
    /// Llave inválida.
    #[error("llave de objeto inválida")]
    Llave,
    /// Falla del servicio (red, timeout, 5xx, permisos).
    #[error("almacén no disponible: {0}")]
    NoDisponible(String),
    /// Configuración.
    #[error("configuración del almacén inválida: {0}")]
    Configuracion(&'static str),
}

/// Almacén de objetos inmutables.
pub trait AlmacenObjetos: Send + Sync {
    /// Guarda `datos` en `llave`. Idempotente: si la llave ya existe con el
    /// mismo contenido responde `Ok`; con otro contenido,
    /// [`ErrorAlmacen::YaExiste`].
    fn guardar<'a>(
        &'a self,
        llave: &'a str,
        datos: Vec<u8>,
        tipo_contenido: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>>;

    /// Lee el objeto completo.
    fn leer<'a>(&'a self, llave: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>>;
}

/// Llaves válidas: `[A-Za-z0-9/._-]`, sin `..` ni `/` inicial, hasta 512
/// caracteres (la misma regla que la columna `artefactos.llave_objeto`).
/// Todos son caracteres no reservados de URI: la llave va tal cual en la
/// ruta, sin codificar.
#[must_use]
pub fn llave_valida(llave: &str) -> bool {
    !llave.is_empty()
        && llave.len() <= 512
        && !llave.starts_with('/')
        && !llave.contains("..")
        && !llave.contains("//")
        && llave
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

/// Nombre de bucket S3: `[a-z0-9.-]{3,63}`.
fn bucket_valido(b: &str) -> bool {
    (3..=63).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
        && !b.starts_with(['.', '-'])
}

fn sha256(datos: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, datos).as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn hmac256(llave: &[u8], datos: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, llave), datos)
}

/// Firma AWS Signature Version 4 de una solicitud a S3 (sin query string).
///
/// `cabeceras`: nombres en minúscula y valores ya recortados; deben incluir
/// `host`, `x-amz-date` y `x-amz-content-sha256`. Devuelve el valor de
/// `Authorization`.
fn firmar_sigv4(
    metodo: &str,
    ruta: &str,
    cabeceras: &BTreeMap<&str, String>,
    hash_cuerpo: &str,
    cred: Credenciales<'_>,
    instante: OffsetDateTime,
) -> String {
    let Credenciales {
        region,
        access_key,
        secret_key,
    } = cred;
    let fecha_hora = formato_amz(instante);
    let fecha = &fecha_hora[..8];
    let mut canonicas = String::new();
    for (n, v) in cabeceras {
        let _ = writeln!(canonicas, "{n}:{v}");
    }
    let firmadas = cabeceras.keys().copied().collect::<Vec<_>>().join(";");
    let solicitud = format!("{metodo}\n{ruta}\n\n{canonicas}\n{firmadas}\n{hash_cuerpo}");
    let alcance = format!("{fecha}/{region}/s3/aws4_request");
    let a_firmar = format!(
        "AWS4-HMAC-SHA256\n{fecha_hora}\n{alcance}\n{}",
        hex(&sha256(solicitud.as_bytes()))
    );
    let semilla = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_fecha = hmac256(semilla.as_bytes(), fecha.as_bytes());
    let k_region = hmac256(k_fecha.as_ref(), region.as_bytes());
    let k_servicio = hmac256(k_region.as_ref(), b"s3");
    let k_firma = hmac256(k_servicio.as_ref(), b"aws4_request");
    let firma = hex(hmac256(k_firma.as_ref(), a_firmar.as_bytes()).as_ref());
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{alcance}, SignedHeaders={firmadas}, Signature={firma}"
    )
}

/// Región y credenciales para [`firmar_sigv4`].
#[derive(Clone, Copy)]
struct Credenciales<'a> {
    region: &'a str,
    access_key: &'a str,
    secret_key: &'a str,
}

/// `YYYYMMDD'T'HHMMSS'Z'` en UTC.
fn formato_amz(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// Configuración de S3 / MinIO. `Debug` no muestra las credenciales.
#[derive(Clone)]
pub struct ConfigS3 {
    /// `https://minio.interno:9000` (o `http://minio:9000` en el compose).
    pub endpoint: String,
    /// Bucket (con Object Lock).
    pub bucket: String,
    /// Región (MinIO acepta cualquiera; por defecto `us-east-1`).
    pub region: String,
    /// Access key.
    pub access_key: SecretString,
    /// Secret key.
    pub secret_key: SecretString,
    /// Admite `http://` (solo la red interna del compose).
    pub permitir_http: bool,
    /// Timeout de cada solicitud.
    pub timeout: Duration,
    /// CA propia de MinIO en PEM (una o varias). Con ella **solo** se
    /// confía en esas anclas; sin ella, en las raíces del sistema.
    pub ca_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for ConfigS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigS3")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("permitir_http", &self.permitir_http)
            .field("ca_propia", &self.ca_pem.is_some())
            .finish_non_exhaustive()
    }
}

/// MinIO / S3 (estilo de ruta: `endpoint/bucket/llave`).
#[derive(Clone)]
pub struct AlmacenS3 {
    http: reqwest::Client,
    base: reqwest::Url,
    host: String,
    bucket: String,
    region: String,
    access_key: SecretString,
    secret_key: SecretString,
}

impl std::fmt::Debug for AlmacenS3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlmacenS3")
            .field("host", &self.host)
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

/// Reintentos ante errores transitorios (red, 5xx, 429): pocos y cortos,
/// porque el worker ya reintenta la subida completa con espera.
const REINTENTOS: u32 = 2;

enum Respuesta {
    Ok(Vec<u8>),
    Estado(StatusCode),
}

impl AlmacenS3 {
    /// Crea el cliente (no hace llamadas de red). Sin redirecciones ni
    /// proxies del entorno; `https` obligatorio salvo `permitir_http`.
    ///
    /// # Errors
    /// [`ErrorAlmacen::Configuracion`].
    pub fn nuevo(c: &ConfigS3) -> Result<Self, ErrorAlmacen> {
        let base = reqwest::Url::parse(&c.endpoint)
            .map_err(|_| ErrorAlmacen::Configuracion("endpoint inválido"))?;
        match base.scheme() {
            "https" => {}
            "http" if c.permitir_http => {}
            _ => {
                return Err(ErrorAlmacen::Configuracion(
                    "el endpoint debe ser https (http solo con permitir_http)",
                ));
            }
        }
        if base.path() != "/" || base.query().is_some() || !base.username().is_empty() {
            return Err(ErrorAlmacen::Configuracion(
                "el endpoint no lleva ruta, consulta ni usuario",
            ));
        }
        let host = match (base.host_str(), base.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => return Err(ErrorAlmacen::Configuracion("endpoint sin host")),
        };
        if !bucket_valido(&c.bucket) {
            return Err(ErrorAlmacen::Configuracion("nombre de bucket inválido"));
        }
        if c.region.is_empty()
            || !c
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ErrorAlmacen::Configuracion("región inválida"));
        }
        let mut http = reqwest::Client::builder();
        if let Some(pem) = &c.ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| ErrorAlmacen::Configuracion("CA de MinIO inválida"))?;
            if certs.is_empty() {
                return Err(ErrorAlmacen::Configuracion("CA de MinIO vacía"));
            }
            http = http.tls_certs_only(certs);
        }
        let http = http
            .timeout(c.timeout)
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(!c.permitir_http)
            .build()
            .map_err(|_| ErrorAlmacen::Configuracion("cliente HTTP"))?;
        Ok(Self {
            http,
            base,
            host,
            bucket: c.bucket.clone(),
            region: c.region.clone(),
            access_key: c.access_key.clone(),
            secret_key: c.secret_key.clone(),
        })
    }

    async fn una_vez(
        &self,
        metodo: reqwest::Method,
        llave: &str,
        cuerpo: Option<(&[u8], &str)>,
    ) -> Result<Respuesta, ErrorAlmacen> {
        let ruta = format!("/{}/{llave}", self.bucket);
        let datos = cuerpo.map_or(&[][..], |(d, _)| d);
        let resumen = sha256(datos);
        let hash_hex = hex(&resumen);
        let mut cab: BTreeMap<&str, String> = BTreeMap::new();
        cab.insert("host", self.host.clone());
        cab.insert("x-amz-content-sha256", hash_hex.clone());
        if let Some((_, tipo)) = cuerpo {
            cab.insert("content-type", tipo.to_owned());
            cab.insert("if-none-match", "*".to_owned());
            cab.insert(
                "x-amz-checksum-sha256",
                base64::engine::general_purpose::STANDARD.encode(resumen),
            );
        }
        let instante = OffsetDateTime::now_utc();
        cab.insert("x-amz-date", formato_amz(instante));
        let autorizacion = firmar_sigv4(
            metodo.as_str(),
            &ruta,
            &cab,
            &hash_hex,
            Credenciales {
                region: &self.region,
                access_key: self.access_key.expose_secret(),
                secret_key: self.secret_key.expose_secret(),
            },
            instante,
        );
        let url = self
            .base
            .join(&ruta)
            .map_err(|_| ErrorAlmacen::Configuracion("ruta"))?;
        let mut req = self
            .http
            .request(metodo, url)
            .header("authorization", autorizacion);
        for (n, v) in &cab {
            if *n != "host" {
                req = req.header(*n, v);
            }
        }
        if let Some((d, _)) = cuerpo {
            req = req.body(d.to_vec());
        }
        let resp = req.send().await.map_err(|e| {
            ErrorAlmacen::NoDisponible(if e.is_timeout() { "timeout" } else { "red" }.into())
        })?;
        let estado = resp.status();
        if !estado.is_success() {
            return Ok(Respuesta::Estado(estado));
        }
        if resp.content_length().is_some_and(|n| n > MAX_OBJETO as u64) {
            return Err(ErrorAlmacen::NoDisponible("objeto demasiado grande".into()));
        }
        let mut resp = resp;
        let mut out = Vec::new();
        while let Some(trozo) = resp
            .chunk()
            .await
            .map_err(|_| ErrorAlmacen::NoDisponible("red".into()))?
        {
            if out.len().saturating_add(trozo.len()) > MAX_OBJETO {
                return Err(ErrorAlmacen::NoDisponible("objeto demasiado grande".into()));
            }
            out.extend_from_slice(&trozo);
        }
        Ok(Respuesta::Ok(out))
    }

    /// Una operación con reintentos acotados ante fallas transitorias.
    async fn con_reintentos(
        &self,
        metodo: &reqwest::Method,
        llave: &str,
        cuerpo: Option<(&[u8], &str)>,
    ) -> Result<Respuesta, ErrorAlmacen> {
        let mut intento = 0;
        loop {
            let r = self.una_vez(metodo.clone(), llave, cuerpo).await;
            let transitorio = match &r {
                Err(ErrorAlmacen::NoDisponible(_)) => true,
                Ok(Respuesta::Estado(s)) => {
                    s.is_server_error() || *s == StatusCode::TOO_MANY_REQUESTS
                }
                _ => false,
            };
            if !transitorio || intento >= REINTENTOS {
                return r;
            }
            intento += 1;
            tokio::time::sleep(Duration::from_millis(100 * u64::from(intento))).await;
        }
    }

    async fn leer_s3(&self, llave: &str) -> Result<Vec<u8>, ErrorAlmacen> {
        if !llave_valida(llave) {
            return Err(ErrorAlmacen::Llave);
        }
        match self
            .con_reintentos(&reqwest::Method::GET, llave, None)
            .await?
        {
            Respuesta::Ok(d) => Ok(d),
            Respuesta::Estado(s) => Err(error_http(s)),
        }
    }

    async fn guardar_s3(
        &self,
        llave: &str,
        datos: Vec<u8>,
        tipo: &str,
    ) -> Result<(), ErrorAlmacen> {
        if !llave_valida(llave) {
            return Err(ErrorAlmacen::Llave);
        }
        if tipo.is_empty() || !tipo.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err(ErrorAlmacen::Configuracion("tipo de contenido"));
        }
        match self
            .con_reintentos(&reqwest::Method::PUT, llave, Some((&datos, tipo)))
            .await?
        {
            Respuesta::Ok(_) => Ok(()),
            // 412: la llave existe. Puede ser nuestro propio PUT anterior
            // cuya respuesta se perdió: si el contenido es idéntico, Ok.
            Respuesta::Estado(StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT) => {
                let existente = self.leer_s3(llave).await?;
                if sha256(&existente) == sha256(&datos) {
                    Ok(())
                } else {
                    Err(ErrorAlmacen::YaExiste)
                }
            }
            Respuesta::Estado(s) => Err(error_http(s)),
        }
    }
}

fn error_http(s: StatusCode) -> ErrorAlmacen {
    match s {
        StatusCode::NOT_FOUND => ErrorAlmacen::NoEncontrado,
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
            ErrorAlmacen::NoDisponible("permiso denegado".into())
        }
        otro => ErrorAlmacen::NoDisponible(format!("HTTP {}", otro.as_u16())),
    }
}

impl AlmacenObjetos for AlmacenS3 {
    fn guardar<'a>(
        &'a self,
        llave: &'a str,
        datos: Vec<u8>,
        tipo_contenido: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>> {
        Box::pin(self.guardar_s3(llave, datos, tipo_contenido))
    }

    fn leer<'a>(&'a self, llave: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>> {
        Box::pin(self.leer_s3(llave))
    }
}

/// Almacén en memoria (pruebas), con la misma semántica que [`AlmacenS3`].
#[derive(Debug, Clone, Default)]
pub struct AlmacenMemoria {
    objetos: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl AlmacenMemoria {
    /// Nuevo almacén vacío.
    #[must_use]
    pub fn nuevo() -> Self {
        Self::default()
    }

    /// Número de objetos guardados.
    #[must_use]
    pub fn cantidad(&self) -> usize {
        self.objetos.lock().map_or(0, |m| m.len())
    }
}

impl AlmacenObjetos for AlmacenMemoria {
    fn guardar<'a>(
        &'a self,
        llave: &'a str,
        datos: Vec<u8>,
        _tipo_contenido: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>> {
        Box::pin(async move {
            if !llave_valida(llave) {
                return Err(ErrorAlmacen::Llave);
            }
            let mut m = self
                .objetos
                .lock()
                .map_err(|_| ErrorAlmacen::NoDisponible("memoria".into()))?;
            match m.get(llave) {
                Some(e) if *e == datos => Ok(()),
                Some(_) => Err(ErrorAlmacen::YaExiste),
                None => {
                    m.insert(llave.to_owned(), datos);
                    Ok(())
                }
            }
        })
    }

    fn leer<'a>(&'a self, llave: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>> {
        Box::pin(async move {
            if !llave_valida(llave) {
                return Err(ErrorAlmacen::Llave);
            }
            self.objetos
                .lock()
                .map_err(|_| ErrorAlmacen::NoDisponible("memoria".into()))?
                .get(llave)
                .cloned()
                .ok_or(ErrorAlmacen::NoEncontrado)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llaves() {
        assert!(llave_valida("900373076/2026/12/abc-1/xml_firmado.xml"));
        assert!(!llave_valida("/absoluta"));
        assert!(!llave_valida("a/../b"));
        assert!(!llave_valida("a//b"));
        assert!(!llave_valida("con espacio"));
        assert!(!llave_valida("a?b"));
        assert!(!llave_valida(""));
        assert!(bucket_valido("fe-documentos"));
        assert!(!bucket_valido("FE"));
        assert!(!bucket_valido("-x-"));
    }

    #[tokio::test]
    async fn memoria_no_sobrescribe() {
        let a = AlmacenMemoria::nuevo();
        a.guardar("x/y.xml", b"uno".to_vec(), "application/xml")
            .await
            .unwrap();
        // Mismo contenido: idempotente.
        a.guardar("x/y.xml", b"uno".to_vec(), "application/xml")
            .await
            .unwrap();
        assert_eq!(
            a.guardar("x/y.xml", b"dos".to_vec(), "application/xml")
                .await,
            Err(ErrorAlmacen::YaExiste)
        );
        assert_eq!(a.leer("x/y.xml").await.unwrap(), b"uno");
        assert_eq!(a.leer("x/z.xml").await, Err(ErrorAlmacen::NoEncontrado));
        assert_eq!(a.cantidad(), 1);
    }

    /// Vector oficial de AWS ("Signature Calculations for the Authorization
    /// Header", ejemplo GET Object) con sus credenciales de ejemplo públicas.
    #[test]
    fn sigv4_vector_de_aws() {
        let instante = OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap(); // 2013-05-24T00:00:00Z
        let vacio = hex(&sha256(b""));
        let mut cab = BTreeMap::new();
        cab.insert("host", "examplebucket.s3.amazonaws.com".to_owned());
        cab.insert("range", "bytes=0-9".to_owned());
        cab.insert("x-amz-content-sha256", vacio.clone());
        cab.insert("x-amz-date", formato_amz(instante));
        let a = firmar_sigv4(
            "GET",
            "/test.txt",
            &cab,
            &vacio,
            Credenciales {
                region: "us-east-1",
                access_key: "AKIAIOSFODNN7EXAMPLE",
                secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            },
            instante,
        );
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn s3_exige_https_y_valida_config() {
        let c = ConfigS3 {
            endpoint: "http://minio:9000".into(),
            bucket: "fe-documentos".into(),
            region: "us-east-1".into(),
            access_key: SecretString::from("ak"),
            secret_key: SecretString::from("sk-no-debe-salir"),
            permitir_http: false,
            timeout: Duration::from_secs(5),
            ca_pem: None,
        };
        assert!(AlmacenS3::nuevo(&c).is_err());
        let c = ConfigS3 {
            permitir_http: true,
            ..c
        };
        let s = AlmacenS3::nuevo(&c).unwrap();
        assert_eq!(s.host, "minio:9000");
        assert!(!format!("{c:?}{s:?}").contains("sk-no-debe-salir"));
        for malo in ["http://minio:9000/ruta", "http://u:p@minio:9000", "ftp://x"] {
            let c = ConfigS3 {
                endpoint: malo.into(),
                ..c.clone()
            };
            assert!(AlmacenS3::nuevo(&c).is_err(), "{malo}");
        }
        let c = ConfigS3 {
            bucket: "Mayus".into(),
            ..c
        };
        assert!(AlmacenS3::nuevo(&c).is_err());
        let c = ConfigS3 {
            bucket: "fe-documentos".into(),
            ca_pem: Some(b"no es PEM".to_vec()),
            ..c
        };
        assert!(AlmacenS3::nuevo(&c).is_err());
    }

    #[tokio::test]
    async fn s3_sin_servidor_es_no_disponible() {
        let c = ConfigS3 {
            endpoint: "http://127.0.0.1:9".into(),
            bucket: "fe-documentos".into(),
            region: "us-east-1".into(),
            access_key: SecretString::from("ak"),
            secret_key: SecretString::from("sk"),
            permitir_http: true,
            timeout: Duration::from_secs(2),
            ca_pem: None,
        };
        let s = AlmacenS3::nuevo(&c).unwrap();
        assert!(matches!(
            s.leer("x/y.xml").await,
            Err(ErrorAlmacen::NoDisponible(_))
        ));
        assert_eq!(s.leer("../x").await, Err(ErrorAlmacen::Llave));
    }
}
