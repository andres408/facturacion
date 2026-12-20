//! Secretos de habilitación: SoftwareID, PIN, TestSetId, clave técnica y
//! contraseña del `.p12`, desde **archivos de secretos** o **Vault KV v2**.
//!
//! Nunca desde variables de entorno con el valor ni desde el código: las
//! variables de entorno o la configuración solo traen **rutas** (el
//! directorio de secretos, el archivo con el token de Vault). Los valores
//! viven en [`SecretString`] (sin `Debug`/`Display` del valor, borrados al
//! soltarlos).
//!
//! # Archivos (`secrets/` o `/run/secrets`)
//!
//! | Archivo | Obligatorio |
//! | --- | --- |
//! | `dian_software_id.txt` | sí |
//! | `dian_pin.txt` | sí |
//! | `dian_test_set_id.txt` | para el set de pruebas |
//! | `dian_clave_tecnica.txt` | para facturas (CUFE) |
//! | `firma_p12_contrasena.txt` | con el firmador `.p12` |
//!
//! Se recortan los espacios y saltos de línea de los extremos. Permisos: el
//! archivo no puede ser escribible por el grupo ni por otros, y si otros
//! pueden leerlo, el directorio debe ser `0700` (la convención de
//! `scripts/generar-secretos-dev.sh`).
//!
//! # Vault KV v2
//!
//! `GET <url>/v1/<montaje>/data/<ruta>` con el token leído de un archivo.
//! Claves: `software_id`, `pin`, `test_set_id`, `clave_tecnica_rango`,
//! `p12_contrasena`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use fe_crypto::Certificado;
use secrecy::{ExposeSecret as _, SecretString};
use zeroize::Zeroizing;

/// Archivo del SoftwareID.
pub const ARCHIVO_SOFTWARE_ID: &str = "dian_software_id.txt";
/// Archivo del PIN del software.
pub const ARCHIVO_PIN: &str = "dian_pin.txt";
/// Archivo del TestSetId.
pub const ARCHIVO_TEST_SET_ID: &str = "dian_test_set_id.txt";
/// Archivo de la clave técnica.
pub const ARCHIVO_CLAVE_TECNICA: &str = "dian_clave_tecnica.txt";
/// Archivo de la contraseña del `.p12`.
pub const ARCHIVO_P12_CONTRASENA: &str = "firma_p12_contrasena.txt";

/// Tamaño máximo de un archivo de secreto.
const MAX_SECRETO: u64 = 8 * 1024;

/// Error al cargar secretos. Nunca incluye valores.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorSecretos {
    /// Falta un secreto obligatorio.
    #[error("falta el secreto {0}")]
    Falta(&'static str),
    /// No se pudo leer (ruta, permisos del sistema).
    #[error("no se pudo leer el secreto {0}")]
    Lectura(String),
    /// Permisos demasiado abiertos.
    #[error(
        "permisos inseguros en {0}: no debe ser escribible por otros, y legible por otros solo dentro de un directorio 0700"
    )]
    Permisos(String),
    /// Vacío, demasiado grande o no UTF-8.
    #[error("el secreto {0} está vacío o no es válido")]
    Invalido(String),
    /// Configuración de Vault inválida.
    #[error("configuración de Vault inválida: {0}")]
    Configuracion(&'static str),
    /// Error de red con Vault.
    #[error("Vault no disponible")]
    Red,
    /// Vault respondió con un estado de error.
    #[error("Vault respondió con estado {0}")]
    Vault(u16),
    /// Respuesta de Vault inesperada.
    #[error("respuesta de Vault inesperada")]
    Respuesta,
}

/// Secretos de la DIAN. Sin `Debug`.
pub struct SecretosDian {
    /// SoftwareID (`sts:SoftwareID`, `softwareCode`).
    pub software_id: SecretString,
    /// PIN del software (CUDE, `SoftwareSecurityCode`).
    pub pin: SecretString,
    /// TestSetId del set de pruebas.
    pub test_set_id: Option<SecretString>,
    /// Clave técnica del rango (CUFE).
    pub clave_tecnica_rango: Option<SecretString>,
    /// Contraseña del `.p12` (firmador local).
    pub p12_contrasena: Option<SecretString>,
}

impl SecretosDian {
    /// TestSetId o error.
    ///
    /// # Errors
    /// [`ErrorSecretos::Falta`].
    pub fn test_set_id(&self) -> Result<&SecretString, ErrorSecretos> {
        self.test_set_id
            .as_ref()
            .ok_or(ErrorSecretos::Falta("TestSetId"))
    }

    /// Clave técnica o error.
    ///
    /// # Errors
    /// [`ErrorSecretos::Falta`].
    pub fn clave_tecnica(&self) -> Result<&SecretString, ErrorSecretos> {
        self.clave_tecnica_rango
            .as_ref()
            .ok_or(ErrorSecretos::Falta("clave técnica"))
    }
}

/// Configuración de Vault KV v2. Sin secretos: el token se lee de
/// `token_archivo`.
#[derive(Debug, Clone)]
pub struct ConfigVaultKv {
    /// URL base, p. ej. `https://vault.interno:8200`.
    pub url: String,
    /// Montaje del motor KV v2 (p. ej. `secret`).
    pub montaje: String,
    /// Ruta del secreto (p. ej. `fe/dian/habilitacion`).
    pub ruta: String,
    /// Archivo con el token de Vault.
    pub token_archivo: PathBuf,
    /// Anclas TLS de Vault (obligatorias con `https`; no se usa el almacén
    /// del sistema).
    pub anclas_tls: Vec<Certificado>,
    /// Admite `http://` (solo el Vault de desarrollo del compose).
    pub permitir_http: bool,
    /// Tiempo máximo de la solicitud.
    pub timeout: Duration,
}

/// Origen de los secretos.
#[derive(Debug, Clone)]
pub enum FuenteSecretos {
    /// Directorio con un archivo por secreto.
    Archivos(PathBuf),
    /// Vault KV v2.
    VaultKv(ConfigVaultKv),
}

#[cfg(unix)]
fn permisos_seguros(ruta: &Path) -> Result<(), ErrorSecretos> {
    use std::os::unix::fs::PermissionsExt as _;
    let mostrar = || ruta.display().to_string();
    let modo = std::fs::metadata(ruta)
        .map_err(|_| ErrorSecretos::Lectura(mostrar()))?
        .permissions()
        .mode();
    if modo & 0o022 != 0 {
        return Err(ErrorSecretos::Permisos(mostrar()));
    }
    if modo & 0o044 != 0 {
        let dir = ruta.parent().unwrap_or_else(|| Path::new("."));
        let modo_dir = std::fs::metadata(dir)
            .map_err(|_| ErrorSecretos::Lectura(mostrar()))?
            .permissions()
            .mode();
        if modo_dir & 0o077 != 0 {
            return Err(ErrorSecretos::Permisos(mostrar()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn permisos_seguros(_ruta: &Path) -> Result<(), ErrorSecretos> {
    Ok(())
}

/// Lee un archivo de secreto (recorta los extremos). `None` si no existe.
///
/// # Errors
/// [`ErrorSecretos`] si existe pero no se puede leer, tiene permisos
/// inseguros, está vacío o pasa de 8 KiB.
pub fn leer_archivo(ruta: &Path) -> Result<Option<SecretString>, ErrorSecretos> {
    use std::io::Read as _;
    let mostrar = || ruta.display().to_string();
    // Se sigue el symlink (Docker/Kubernetes montan secretos así) y todo
    // se mide sobre el archivo abierto: tamaño y tipo del destino real.
    let real = match std::fs::canonicalize(ruta) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ErrorSecretos::Lectura(mostrar())),
        Ok(r) => r,
    };
    permisos_seguros(&real)?;
    let f = std::fs::File::open(&real).map_err(|_| ErrorSecretos::Lectura(mostrar()))?;
    let m = f
        .metadata()
        .map_err(|_| ErrorSecretos::Lectura(mostrar()))?;
    if !m.is_file() || m.len() > MAX_SECRETO {
        return Err(ErrorSecretos::Invalido(mostrar()));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    f.take(MAX_SECRETO.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| ErrorSecretos::Lectura(mostrar()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SECRETO {
        return Err(ErrorSecretos::Invalido(mostrar()));
    }
    let texto = std::str::from_utf8(&bytes).map_err(|_| ErrorSecretos::Invalido(mostrar()))?;
    let t = texto.trim();
    if t.is_empty() {
        return Err(ErrorSecretos::Invalido(mostrar()));
    }
    Ok(Some(SecretString::from(t)))
}

fn obligatorio(dir: &Path, archivo: &'static str) -> Result<SecretString, ErrorSecretos> {
    leer_archivo(&dir.join(archivo))?.ok_or(ErrorSecretos::Falta(archivo))
}

#[derive(serde::Deserialize)]
struct Kv {
    data: KvDatos,
}

#[derive(serde::Deserialize)]
struct KvDatos {
    data: CamposKv,
}

#[derive(serde::Deserialize)]
struct CamposKv {
    software_id: Option<SecretString>,
    pin: Option<SecretString>,
    test_set_id: Option<SecretString>,
    #[serde(rename = "clave_tecnica")]
    clave_tecnica_rango: Option<SecretString>,
    p12_contrasena: Option<SecretString>,
}

fn no_vacio(s: Option<SecretString>) -> Option<SecretString> {
    s.filter(|v| !v.expose_secret().trim().is_empty())
}

/// Interpreta la respuesta JSON de Vault KV v2 (`data.data`).
///
/// # Errors
/// [`ErrorSecretos::Respuesta`] o [`ErrorSecretos::Falta`].
pub fn analizar_kv(json: &[u8]) -> Result<SecretosDian, ErrorSecretos> {
    let kv: Kv = serde_json::from_slice(json).map_err(|_| ErrorSecretos::Respuesta)?;
    let c = kv.data.data;
    Ok(SecretosDian {
        software_id: no_vacio(c.software_id).ok_or(ErrorSecretos::Falta("software_id"))?,
        pin: no_vacio(c.pin).ok_or(ErrorSecretos::Falta("pin"))?,
        test_set_id: no_vacio(c.test_set_id),
        clave_tecnica_rango: no_vacio(c.clave_tecnica_rango),
        p12_contrasena: no_vacio(c.p12_contrasena),
    })
}

fn segmento_valido(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.'))
}

impl FuenteSecretos {
    /// Carga los secretos.
    ///
    /// # Errors
    /// [`ErrorSecretos`].
    pub async fn cargar(&self) -> Result<SecretosDian, ErrorSecretos> {
        match self {
            Self::Archivos(dir) => {
                let dir = dir.clone();
                tokio::task::spawn_blocking(move || {
                    Ok(SecretosDian {
                        software_id: obligatorio(&dir, ARCHIVO_SOFTWARE_ID)?,
                        pin: obligatorio(&dir, ARCHIVO_PIN)?,
                        test_set_id: leer_archivo(&dir.join(ARCHIVO_TEST_SET_ID))?,
                        clave_tecnica_rango: leer_archivo(&dir.join(ARCHIVO_CLAVE_TECNICA))?,
                        p12_contrasena: leer_archivo(&dir.join(ARCHIVO_P12_CONTRASENA))?,
                    })
                })
                .await
                .map_err(|_| ErrorSecretos::Lectura("tarea".into()))?
            }
            Self::VaultKv(c) => cargar_vault(c).await,
        }
    }
}

async fn cargar_vault(c: &ConfigVaultKv) -> Result<SecretosDian, ErrorSecretos> {
    analizar_kv(&obtener_kv(c).await?)
}

/// Lee un campo de texto de un secreto Vault KV v2 cualquiera (`data.data`):
/// por ejemplo la clave técnica de un rango guardada en su propia ruta.
///
/// # Errors
/// [`ErrorSecretos::Falta`] si el campo no existe o está vacío;
/// [`ErrorSecretos::Respuesta`] si `data.data` no es un mapa de cadenas; los
/// demás errores de red, TLS y configuración de Vault.
pub async fn leer_campo_kv(
    c: &ConfigVaultKv,
    campo: &'static str,
) -> Result<SecretString, ErrorSecretos> {
    #[derive(serde::Deserialize)]
    struct Mapa {
        data: MapaDatos,
    }
    #[derive(serde::Deserialize)]
    struct MapaDatos {
        data: std::collections::BTreeMap<String, SecretString>,
    }
    let crudo = obtener_kv(c).await?;
    let mut m: Mapa = serde_json::from_slice(&crudo).map_err(|_| ErrorSecretos::Respuesta)?;
    no_vacio(m.data.data.remove(campo)).ok_or(ErrorSecretos::Falta(campo))
}

/// `GET <url>/v1/<montaje>/data/<ruta>`: cuerpo de la respuesta (acotado).
async fn obtener_kv(c: &ConfigVaultKv) -> Result<Zeroizing<Vec<u8>>, ErrorSecretos> {
    let url = c.url.trim_end_matches('/');
    let https = url.starts_with("https://");
    if !https && !(c.permitir_http && http_permitido(url)) {
        return Err(ErrorSecretos::Configuracion(
            "la URL de Vault debe ser https (http solo hacia loopback o el host `vault` del compose)",
        ));
    }
    if https && c.anclas_tls.is_empty() {
        return Err(ErrorSecretos::Configuracion(
            "faltan las anclas TLS de Vault (no se usa el almacén del sistema)",
        ));
    }
    if !segmento_valido(&c.montaje) || !segmento_valido(&c.ruta) {
        return Err(ErrorSecretos::Configuracion("montaje o ruta inválidos"));
    }
    let token = leer_archivo(&c.token_archivo)?.ok_or(ErrorSecretos::Falta("token de Vault"))?;
    let certs = c
        .anclas_tls
        .iter()
        .map(|a| reqwest::Certificate::from_der(a.der()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorSecretos::Configuracion("ancla TLS inválida"))?;
    let http = reqwest::Client::builder()
        .tls_certs_only(certs)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(c.timeout)
        .build()
        .map_err(|_| ErrorSecretos::Configuracion("cliente HTTP"))?;
    let destino = format!("{url}/v1/{}/data/{}", c.montaje, c.ruta);
    let resp = http
        .get(destino)
        .header("X-Vault-Token", token.expose_secret())
        .send()
        .await
        .map_err(|_| ErrorSecretos::Red)?;
    let estado = resp.status().as_u16();
    if estado != 200 {
        return Err(ErrorSecretos::Vault(estado));
    }
    if resp.content_length().is_some_and(|n| n > MAX_RESPUESTA_KV) {
        return Err(ErrorSecretos::Respuesta);
    }
    let mut resp = resp;
    let mut cuerpo = Zeroizing::new(Vec::new());
    while let Some(trozo) = resp.chunk().await.map_err(|_| ErrorSecretos::Red)? {
        if u64::try_from(cuerpo.len().saturating_add(trozo.len())).unwrap_or(u64::MAX)
            > MAX_RESPUESTA_KV
        {
            return Err(ErrorSecretos::Respuesta);
        }
        cuerpo.extend_from_slice(&trozo);
    }
    Ok(cuerpo)
}

/// Tope de la respuesta de Vault KV (los secretos de la DIAN son cortos).
const MAX_RESPUESTA_KV: u64 = 64 * 1024;

/// `http://` solo hacia loopback o el servicio `vault` del compose.
fn http_permitido(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "http"
            && u.username().is_empty()
            && u.password().is_none()
            && u.host_str()
                .is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "[::1]" | "::1" | "vault"))
    })
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn dir_temporal(nombre: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("fe-dian-secretos-{nombre}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        d
    }

    #[cfg(unix)]
    fn chmod(p: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))
            .unwrap_or_else(|e| panic!("{e}"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn archivos_con_permisos() {
        let d = dir_temporal("ok");
        chmod(&d, 0o700);
        for (a, v) in [
            (ARCHIVO_SOFTWARE_ID, "sw-ficticio\n"),
            (ARCHIVO_PIN, " 12345 \n"),
            (ARCHIVO_TEST_SET_ID, "00000000-0000-4000-8000-000000000001"),
        ] {
            std::fs::write(d.join(a), v).unwrap_or_else(|e| panic!("{e}"));
            chmod(&d.join(a), 0o644);
        }
        let s = FuenteSecretos::Archivos(d.clone())
            .cargar()
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.pin.expose_secret(), "12345");
        assert_eq!(s.software_id.expose_secret(), "sw-ficticio");
        assert!(s.clave_tecnica_rango.is_none());
        assert_eq!(
            s.clave_tecnica().err(),
            Some(ErrorSecretos::Falta("clave técnica"))
        );
        // Directorio abierto + archivo legible por otros: rechazado.
        chmod(&d, 0o755);
        let e = FuenteSecretos::Archivos(d.clone()).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Permisos(_))), "{e:?}");
        // ... salvo que el archivo sea solo del dueño.
        for a in [ARCHIVO_SOFTWARE_ID, ARCHIVO_PIN, ARCHIVO_TEST_SET_ID] {
            chmod(&d.join(a), 0o600);
        }
        assert!(FuenteSecretos::Archivos(d.clone()).cargar().await.is_ok());
        // Escribible por otros: siempre rechazado.
        chmod(&d.join(ARCHIVO_PIN), 0o622);
        let e = FuenteSecretos::Archivos(d.clone()).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Permisos(_))));
        // Falta uno obligatorio; el error no revela valores.
        std::fs::remove_file(d.join(ARCHIVO_PIN)).unwrap_or_else(|e| panic!("{e}"));
        let e = FuenteSecretos::Archivos(d.clone()).cargar().await.err();
        assert_eq!(e, Some(ErrorSecretos::Falta(ARCHIVO_PIN)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn kv_v2() {
        let json = br#"{"request_id":"x","data":{"data":{"software_id":"sw","pin":"1","test_set_id":"t","clave_tecnica":""},"metadata":{"version":3}}}"#;
        let s = analizar_kv(json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.pin.expose_secret(), "1");
        assert!(s.clave_tecnica_rango.is_none(), "vacío = ausente");
        assert_eq!(
            analizar_kv(br#"{"data":{"data":{"pin":"1"}}}"#).err(),
            Some(ErrorSecretos::Falta("software_id"))
        );
        assert_eq!(
            analizar_kv(b"no json").err(),
            Some(ErrorSecretos::Respuesta)
        );
    }

    #[tokio::test]
    async fn vault_exige_tls_con_anclas() {
        let c = ConfigVaultKv {
            url: "http://vault:8200".into(),
            montaje: "secret".into(),
            ruta: "fe/dian".into(),
            token_archivo: PathBuf::from("/no/existe"),
            anclas_tls: vec![],
            permitir_http: false,
            timeout: Duration::from_secs(1),
        };
        let e = FuenteSecretos::VaultKv(c.clone()).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Configuracion(_))));
        let c = ConfigVaultKv {
            url: "https://vault:8200".into(),
            ..c
        };
        let e = FuenteSecretos::VaultKv(c.clone()).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Configuracion(_))));
        let c = ConfigVaultKv {
            url: "http://vault:8200".into(),
            permitir_http: true,
            ruta: "../sys".into(),
            ..c
        };
        let e = FuenteSecretos::VaultKv(c).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Configuracion(_))));
    }

    #[test]
    fn http_solo_loopback_o_vault() {
        assert!(http_permitido("http://127.0.0.1:8200"));
        assert!(http_permitido("http://vault:8200"));
        assert!(http_permitido("http://localhost:8200"));
        assert!(!http_permitido("http://vault.ejemplo.com:8200"));
        assert!(!http_permitido("http://10.0.0.5:8200"));
        assert!(!http_permitido("http://u:p@vault:8200"));
        assert!(!http_permitido("https://vault:8200"));
    }

    #[tokio::test]
    async fn http_externo_rechazado_aunque_se_permita() {
        let c = ConfigVaultKv {
            url: "http://vault.ejemplo.com:8200".into(),
            montaje: "secret".into(),
            ruta: "fe/dian".into(),
            token_archivo: PathBuf::from("/no/existe"),
            anclas_tls: vec![],
            permitir_http: true,
            timeout: Duration::from_secs(1),
        };
        let e = FuenteSecretos::VaultKv(c).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Configuracion(_))));
    }

    /// Respuesta de Vault más grande que el tope: se corta sin leerla toda.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn respuesta_de_vault_con_tope() {
        use std::io::{Read as _, Write as _};
        let d = dir_temporal("vault-tope");
        chmod(&d, 0o700);
        let token = d.join("token");
        std::fs::write(&token, "token-ficticio").unwrap_or_else(|e| panic!("{e}"));
        chmod(&token, 0o600);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let puerto = l.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let cuerpo = vec![b'a'; 200 * 1024];
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(&cuerpo);
            }
        });
        let c = ConfigVaultKv {
            url: format!("http://127.0.0.1:{puerto}"),
            montaje: "secret".into(),
            ruta: "fe/dian".into(),
            token_archivo: token,
            anclas_tls: vec![],
            permitir_http: true,
            timeout: Duration::from_secs(5),
        };
        let e = FuenteSecretos::VaultKv(c).cargar().await.err();
        assert!(matches!(e, Some(ErrorSecretos::Respuesta)), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `leer_campo_kv` devuelve un campo arbitrario de `data.data`.
    #[tokio::test]
    async fn campo_arbitrario_de_kv() {
        use std::io::{Read as _, Write as _};
        let d = dir_temporal("vault-campo");
        chmod(&d, 0o700);
        let token = d.join("token");
        std::fs::write(&token, "token-ficticio").unwrap_or_else(|e| panic!("{e}"));
        chmod(&token, 0o600);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let puerto = l.local_addr().unwrap_or_else(|e| panic!("{e}")).port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = l.accept() {
                    let mut b = [0u8; 4096];
                    let _ = s.read(&mut b);
                    let cuerpo =
                        br#"{"data":{"data":{"clave_tecnica":"valor-ficticio","vacio":""}}}"#;
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        cuerpo.len()
                    );
                    let _ = s.write_all(cuerpo);
                }
            }
        });
        let c = ConfigVaultKv {
            url: format!("http://127.0.0.1:{puerto}"),
            montaje: "secret".into(),
            ruta: "fe/rangos/setp".into(),
            token_archivo: token,
            anclas_tls: vec![],
            permitir_http: true,
            timeout: Duration::from_secs(5),
        };
        let v = leer_campo_kv(&c, "clave_tecnica")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v.expose_secret(), "valor-ficticio");
        assert_eq!(
            leer_campo_kv(&c, "vacio").await.err(),
            Some(ErrorSecretos::Falta("vacio"))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un symlink se sigue y el límite se mide sobre el destino real.
    #[cfg(unix)]
    #[test]
    fn symlink_se_mide_en_el_destino() {
        let d = dir_temporal("symlink");
        chmod(&d, 0o700);
        let grande = d.join("grande");
        std::fs::write(&grande, vec![b'x'; 9 * 1024]).unwrap_or_else(|e| panic!("{e}"));
        chmod(&grande, 0o600);
        let enlace = d.join("enlace");
        std::os::unix::fs::symlink(&grande, &enlace).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            leer_archivo(&enlace),
            Err(ErrorSecretos::Invalido(_))
        ));
        let chico = d.join("chico");
        std::fs::write(&chico, "valor\n").unwrap_or_else(|e| panic!("{e}"));
        chmod(&chico, 0o600);
        let enlace2 = d.join("enlace2");
        std::os::unix::fs::symlink(&chico, &enlace2).unwrap_or_else(|e| panic!("{e}"));
        let v = leer_archivo(&enlace2).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            v.map(|x| x.expose_secret().to_owned()).as_deref(),
            Some("valor")
        );
        // Symlink roto: como ausente.
        let roto = d.join("roto");
        std::os::unix::fs::symlink(d.join("no-existe"), &roto).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(leer_archivo(&roto), Ok(None)));
        let _ = std::fs::remove_dir_all(&d);
    }
}
