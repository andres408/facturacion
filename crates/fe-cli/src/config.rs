//! Configuración de `fe-cli` (JSON, **sin secretos**).
//!
//! Los secretos (SoftwareID, PIN, TestSetId, clave técnica, contraseña del
//! `.p12`, tokens de Vault) nunca van en este archivo: se leen de un
//! directorio de archivos o de Vault KV. Ver `deploy/fe-cli.ejemplo.json` y
//! `docs/habilitacion.md`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use fe_crypto::{AnclaConfianza, CadenaCertificados, Certificado, Crl};
use fe_dian::secretos::{ConfigVaultKv, FuenteSecretos};
use fe_domain::Tercero;
use serde::Deserialize;
use time::Date;

use crate::flujo::ErrorCli;

/// Configuración completa.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// URL del servicio. Por omisión, habilitación
    /// ([`fe_dian::URL_HABILITACION`]).
    #[serde(default)]
    pub url: Option<String>,
    /// Certificados (PEM) en los que se confía para el TLS de la DIAN. Es
    /// la **única** fuente de confianza TLS: no se usa el almacén del
    /// sistema.
    pub anclas_tls: Vec<PathBuf>,
    /// TLS mutuo (anexo pág. 323): presenta el certificado de firma como
    /// certificado de cliente. Apagado por defecto; solo con firmador
    /// `p12` (ver docs/habilitacion.md).
    #[serde(default)]
    pub tls_mutuo: bool,
    /// Origen de los secretos.
    pub secretos: ConfigSecretos,
    /// Firmador (certificado de firma ONAC).
    pub firmador: ConfigFirmador,
    /// Confianza para verificar la firma propia antes de enviar.
    pub confianza_firma: ConfigConfianza,
    /// Facturador electrónico.
    pub emisor: Tercero,
    /// NIT del proveedor tecnológico (`accountCodeT`); por omisión, el del
    /// emisor (software propio).
    #[serde(default)]
    pub nit_proveedor: Option<String>,
    /// Código `ppp` del nombre de archivo (`000`: software propio).
    #[serde(default = "ppp_propio")]
    pub ppp: String,
    /// Adquirentes del set (al menos uno). Por omisión: una persona
    /// jurídica y una natural ficticias.
    #[serde(default)]
    pub adquirentes: Vec<Tercero>,
    /// Rango de numeración asignado al set de pruebas (catálogo de
    /// participantes, sección "Rangos de numeración").
    pub numeracion: ConfigNumeracion,
}

fn ppp_propio() -> String {
    fe_dian::nombres::PPP_SOFTWARE_PROPIO.to_owned()
}

/// Origen de los secretos.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigSecretos {
    /// Directorio con un archivo por secreto (ver [`fe_dian::secretos`]).
    Archivos {
        /// Directorio (`0700`).
        directorio: PathBuf,
    },
    /// Vault KV v2.
    VaultKv {
        /// URL base de Vault.
        url: String,
        /// Montaje KV v2.
        montaje: String,
        /// Ruta del secreto.
        ruta: String,
        /// Archivo con el token de Vault.
        token_archivo: PathBuf,
        /// Certificados (PEM) para el TLS de Vault.
        #[serde(default)]
        anclas_tls: Vec<PathBuf>,
        /// Admite `http://` (solo el Vault de desarrollo).
        #[serde(default)]
        permitir_http: bool,
    },
}

/// Firmador.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "tipo", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigFirmador {
    /// `.p12` local; la contraseña viene de los secretos
    /// (`firma_p12_contrasena`).
    P12 {
        /// Ruta del `.p12`.
        archivo: PathBuf,
    },
    /// Vault Transit.
    Vault {
        /// URL base de Vault.
        url: String,
        /// Montaje de Transit.
        montaje: String,
        /// Nombre de la llave.
        llave: String,
        /// Versión de la llave (`0`: la más reciente).
        #[serde(default)]
        version_llave: u32,
        /// Archivo con el token de Vault.
        token_archivo: PathBuf,
        /// Cadena del certificado (PEM, firmante primero).
        cadena: PathBuf,
        /// Certificados (PEM) para el TLS de Vault (obligatorios con `https`).
        #[serde(default)]
        anclas_tls: Vec<PathBuf>,
        /// Admite `http://` (solo el Vault de desarrollo).
        #[serde(default)]
        permitir_http: bool,
    },
}

/// Confianza para la firma XAdES.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigConfianza {
    /// Raíces (PEM).
    pub raices: Vec<PathBuf>,
    /// Intermedios (PEM).
    #[serde(default)]
    pub intermedios: Vec<PathBuf>,
    /// CRL (PEM) de cada emisor de la cadena.
    pub crls: Vec<PathBuf>,
}

/// Rango de numeración del set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigNumeracion {
    /// Número de resolución.
    pub resolucion: String,
    /// Prefijo (p. ej. `SETP`).
    pub prefijo: String,
    /// Primer número.
    pub desde: u64,
    /// Último número.
    pub hasta: u64,
    /// Vigencia desde.
    pub vigencia_desde: Date,
    /// Vigencia hasta.
    pub vigencia_hasta: Date,
}

const MAX_CONFIG: u64 = 1024 * 1024;

impl Config {
    /// Lee y valida la configuración.
    ///
    /// # Errors
    /// [`ErrorCli::Config`].
    pub fn leer(ruta: &Path) -> Result<Self, ErrorCli> {
        let texto = leer_texto(ruta, MAX_CONFIG)?;
        let c: Self = serde_json::from_str(&texto)
            .map_err(|e| ErrorCli::Config(format!("{}: {e}", ruta.display())))?;
        c.validar()?;
        Ok(c)
    }

    /// Validaciones que no hace serde.
    ///
    /// # Errors
    /// [`ErrorCli::Config`].
    pub fn validar(&self) -> Result<(), ErrorCli> {
        let n = &self.numeracion;
        if n.desde == 0 || n.desde > n.hasta {
            return Err(ErrorCli::Config("numeracion: rango vacío".into()));
        }
        if n.vigencia_desde > n.vigencia_hasta {
            return Err(ErrorCli::Config("numeracion: vigencia invertida".into()));
        }
        if self.tls_mutuo && !matches!(self.firmador, ConfigFirmador::P12 { .. }) {
            return Err(ErrorCli::Config(
                "tls_mutuo solo con firmador p12 (con Vault Transit aún no está implementado)"
                    .into(),
            ));
        }
        if self.anclas_tls.is_empty() {
            return Err(ErrorCli::Config(
                "anclas_tls: se necesita al menos un certificado de la DIAN".into(),
            ));
        }
        self.emisor
            .validar()
            .map_err(|e| ErrorCli::Config(format!("emisor: {e}")))?;
        for a in &self.adquirentes {
            a.validar()
                .map_err(|e| ErrorCli::Config(format!("adquirente: {e}")))?;
        }
        Ok(())
    }

    /// NIT del emisor (sin DV).
    #[must_use]
    pub fn nit(&self) -> &str {
        self.emisor.identificacion.numero()
    }

    /// Fuente de secretos.
    ///
    /// # Errors
    /// [`ErrorCli::Config`] si no se pueden leer las anclas.
    pub fn fuente_secretos(&self) -> Result<FuenteSecretos, ErrorCli> {
        Ok(match &self.secretos {
            ConfigSecretos::Archivos { directorio } => FuenteSecretos::Archivos(directorio.clone()),
            ConfigSecretos::VaultKv {
                url,
                montaje,
                ruta,
                token_archivo,
                anclas_tls,
                permitir_http,
            } => FuenteSecretos::VaultKv(ConfigVaultKv {
                url: url.clone(),
                montaje: montaje.clone(),
                ruta: ruta.clone(),
                token_archivo: token_archivo.clone(),
                anclas_tls: certificados(anclas_tls)?,
                permitir_http: *permitir_http,
                timeout: Duration::from_secs(10),
            }),
        })
    }

    /// Anclas TLS de la DIAN.
    ///
    /// # Errors
    /// [`ErrorCli::Config`].
    pub fn anclas(&self) -> Result<Vec<Certificado>, ErrorCli> {
        certificados(&self.anclas_tls)
    }

    /// Confianza de la firma.
    ///
    /// # Errors
    /// [`ErrorCli::Config`].
    pub fn ancla_firma(&self) -> Result<AnclaConfianza, ErrorCli> {
        let c = &self.confianza_firma;
        let mut crls = Vec::new();
        for r in &c.crls {
            let t = leer_texto(r, MAX_CONFIG * 16)?;
            crls.extend(
                Crl::desde_pem(&t)
                    .map_err(|e| ErrorCli::Config(format!("{}: {e}", r.display())))?,
            );
        }
        Ok(AnclaConfianza::nueva(
            certificados(&c.raices)?,
            certificados(&c.intermedios)?,
            crls,
        ))
    }
}

/// Lee una cadena de certificados PEM.
///
/// # Errors
/// [`ErrorCli::Config`].
pub fn cadena(ruta: &Path) -> Result<CadenaCertificados, ErrorCli> {
    CadenaCertificados::nueva(certificados(std::slice::from_ref(&ruta.to_path_buf()))?)
        .map_err(|e| ErrorCli::Config(format!("{}: {e}", ruta.display())))
}

pub(crate) fn certificados(rutas: &[PathBuf]) -> Result<Vec<Certificado>, ErrorCli> {
    let mut v = Vec::new();
    for r in rutas {
        let t = leer_texto(r, MAX_CONFIG)?;
        v.extend(
            Certificado::desde_pem(&t)
                .map_err(|e| ErrorCli::Config(format!("{}: {e}", r.display())))?,
        );
    }
    Ok(v)
}

fn leer_texto(ruta: &Path, max: u64) -> Result<String, ErrorCli> {
    use std::io::Read as _;
    let f = std::fs::File::open(ruta)
        .map_err(|e| ErrorCli::Config(format!("{}: {e}", ruta.display())))?;
    let mut t = String::new();
    f.take(max.saturating_add(1))
        .read_to_string(&mut t)
        .map_err(|e| ErrorCli::Config(format!("{}: {e}", ruta.display())))?;
    if u64::try_from(t.len()).unwrap_or(u64::MAX) > max {
        return Err(ErrorCli::Config(format!(
            "{}: demasiado grande",
            ruta.display()
        )));
    }
    Ok(t)
}

#[cfg(test)]
mod pruebas {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const EJEMPLO: &str = include_str!("../../../deploy/fe-cli.ejemplo.json");

    #[test]
    fn el_ejemplo_se_lee() {
        let c: Config = serde_json::from_str(EJEMPLO).unwrap();
        c.validar().unwrap();
        assert!(!c.tls_mutuo, "apagado por defecto");
        assert_eq!(c.ppp, "000");
        assert!(matches!(c.firmador, ConfigFirmador::P12 { .. }));
        assert!(matches!(c.secretos, ConfigSecretos::Archivos { .. }));
        assert_eq!(c.nit(), "900373076");
    }

    #[test]
    fn campos_desconocidos_y_rango_vacio() {
        let mut v: serde_json::Value = serde_json::from_str(EJEMPLO).unwrap();
        v["pin"] = serde_json::json!("12345");
        assert!(
            serde_json::from_value::<Config>(v).is_err(),
            "no se aceptan secretos en el JSON"
        );
        let mut v: serde_json::Value = serde_json::from_str(EJEMPLO).unwrap();
        v["numeracion"]["desde"] = serde_json::json!(10);
        v["numeracion"]["hasta"] = serde_json::json!(9);
        let c: Config = serde_json::from_value(v).unwrap();
        assert!(c.validar().is_err());
        // TLS mutuo con Vault Transit: todavía no.
        let mut v: serde_json::Value = serde_json::from_str(EJEMPLO).unwrap();
        v["tls_mutuo"] = serde_json::json!(true);
        let c: Config = serde_json::from_value(v.clone()).unwrap();
        c.validar().unwrap();
        v["firmador"] = serde_json::json!({"tipo": "vault", "url": "https://v", "montaje": "transit",
            "llave": "k", "token_archivo": "t", "cadena": "c"});
        let c: Config = serde_json::from_value(v).unwrap();
        assert!(c.validar().is_err());
    }
}
