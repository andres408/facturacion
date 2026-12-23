//! Secretos de emisión por **referencia**: la base solo guarda
//! `emisores.secretos_ref` (SoftwareID y PIN) y
//! `rangos_numeracion.clave_tecnica_ref` (clave técnica); este módulo
//! resuelve la referencia contra Vault KV v2 (producción) o un directorio de
//! secretos (desarrollo). Los valores viven en [`PinSoftware`] /
//! [`ClaveTecnica`] (sin `Debug` ni `Clone`) y nunca se registran.
//!
//! | Fuente | Referencia `r` |
//! | --- | --- |
//! | Vault KV v2 | `GET /v1/<montaje>/data/<base>/<r>`, campos `software_id`, `pin` o `clave_tecnica` |
//! | Archivos | `<dir>/<r>/software_id.txt`, `<dir>/<r>/pin.txt`, `<dir>/<r>/clave_tecnica.txt` |

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use crate::secretos::{ConfigVaultKv, leer_archivo, leer_campo_kv};
use fe_crypto::{ClaveTecnica, PinSoftware};
use secrecy::{ExposeSecret as _, SecretString};

/// Futuro en caja.
pub type Futuro<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// SoftwareID y PIN de un emisor.
pub struct SecretosSoftware {
    /// `sts:SoftwareID` (va en claro en el XML).
    pub software_id: String,
    /// PIN del software.
    pub pin: PinSoftware,
}

/// Error al resolver un secreto (sin valores).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorSecreto {
    /// Referencia con caracteres no permitidos.
    #[error("referencia de secreto inválida")]
    Referencia,
    /// No existe o está vacío.
    #[error("falta el secreto {0}")]
    Falta(&'static str),
    /// Fuente no disponible (red, Vault, archivo).
    #[error("fuente de secretos no disponible")]
    NoDisponible,
    /// Valor con formato inválido.
    #[error("secreto con formato inválido")]
    Formato,
}

/// Resuelve los secretos de emisión.
pub trait ProveedorSecretos: Send + Sync {
    /// SoftwareID y PIN de `referencia`.
    fn software<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<SecretosSoftware, ErrorSecreto>>;

    /// Clave técnica de `referencia`.
    fn clave_tecnica<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<ClaveTecnica, ErrorSecreto>>;
}

/// Misma regla que los `CHECK` de la base: `[a-z0-9][a-z0-9_.-]{0,127}`.
#[must_use]
pub fn referencia_valida(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 128
        && !r.contains("..")
        && r.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && r.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

fn pin(s: &SecretString) -> Result<PinSoftware, ErrorSecreto> {
    PinSoftware::nuevo(s.expose_secret().to_owned()).map_err(|_| ErrorSecreto::Formato)
}

fn clave(s: &SecretString) -> Result<ClaveTecnica, ErrorSecreto> {
    ClaveTecnica::desde_secreto(s).map_err(|_| ErrorSecreto::Formato)
}

/// Directorio de secretos (desarrollo).
#[derive(Debug, Clone)]
pub struct SecretosArchivos {
    dir: PathBuf,
}

impl SecretosArchivos {
    /// Fuente sobre `dir`.
    #[must_use]
    pub fn nueva(dir: PathBuf) -> Self {
        Self { dir }
    }

    async fn leer(&self, r: &str, archivo: &'static str) -> Result<SecretString, ErrorSecreto> {
        if !referencia_valida(r) {
            return Err(ErrorSecreto::Referencia);
        }
        let ruta = self.dir.join(r).join(archivo);
        tokio::task::spawn_blocking(move || leer_archivo(&ruta))
            .await
            .map_err(|_| ErrorSecreto::NoDisponible)?
            .map_err(|_| ErrorSecreto::NoDisponible)?
            .ok_or(ErrorSecreto::Falta(archivo))
    }
}

impl ProveedorSecretos for SecretosArchivos {
    fn software<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<SecretosSoftware, ErrorSecreto>> {
        Box::pin(async move {
            let id = self.leer(referencia, "software_id.txt").await?;
            let p = self.leer(referencia, "pin.txt").await?;
            Ok(SecretosSoftware {
                software_id: id.expose_secret().to_owned(),
                pin: pin(&p)?,
            })
        })
    }

    fn clave_tecnica<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<ClaveTecnica, ErrorSecreto>> {
        Box::pin(async move { clave(&self.leer(referencia, "clave_tecnica.txt").await?) })
    }
}

/// Vault KV v2 (producción).
#[derive(Debug, Clone)]
pub struct SecretosVaultKv {
    /// Configuración base; `ruta` es el prefijo al que se agrega la referencia.
    pub config: ConfigVaultKv,
}

impl SecretosVaultKv {
    fn para(&self, r: &str) -> Result<ConfigVaultKv, ErrorSecreto> {
        if !referencia_valida(r) {
            return Err(ErrorSecreto::Referencia);
        }
        let mut c = self.config.clone();
        c.ruta = format!("{}/{r}", c.ruta.trim_end_matches('/'));
        Ok(c)
    }

    async fn campo(&self, r: &str, campo: &'static str) -> Result<SecretString, ErrorSecreto> {
        let c = self.para(r)?;
        leer_campo_kv(&c, campo).await.map_err(|e| match e {
            crate::secretos::ErrorSecretos::Falta(_) => ErrorSecreto::Falta(campo),
            _ => ErrorSecreto::NoDisponible,
        })
    }
}

impl ProveedorSecretos for SecretosVaultKv {
    fn software<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<SecretosSoftware, ErrorSecreto>> {
        Box::pin(async move {
            let id = self.campo(referencia, "software_id").await?;
            let p = self.campo(referencia, "pin").await?;
            Ok(SecretosSoftware {
                software_id: id.expose_secret().to_owned(),
                pin: pin(&p)?,
            })
        })
    }

    fn clave_tecnica<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<ClaveTecnica, ErrorSecreto>> {
        Box::pin(async move { clave(&self.campo(referencia, "clave_tecnica").await?) })
    }
}

/// En memoria (pruebas). Sin `Debug` de los valores.
#[derive(Default)]
pub struct SecretosMemoria {
    software: HashMap<String, (String, SecretString)>,
    claves: HashMap<String, SecretString>,
}

impl SecretosMemoria {
    /// Agrega SoftwareID y PIN.
    #[must_use]
    pub fn con_software(mut self, r: &str, software_id: &str, pin: &str) -> Self {
        self.software.insert(
            r.to_owned(),
            (software_id.to_owned(), SecretString::from(pin)),
        );
        self
    }

    /// Agrega una clave técnica.
    #[must_use]
    pub fn con_clave(mut self, r: &str, clave: &str) -> Self {
        self.claves.insert(r.to_owned(), SecretString::from(clave));
        self
    }
}

impl ProveedorSecretos for SecretosMemoria {
    fn software<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<SecretosSoftware, ErrorSecreto>> {
        Box::pin(async move {
            let (id, p) = self
                .software
                .get(referencia)
                .ok_or(ErrorSecreto::Falta("software"))?;
            Ok(SecretosSoftware {
                software_id: id.clone(),
                pin: pin(p)?,
            })
        })
    }

    fn clave_tecnica<'a>(
        &'a self,
        referencia: &'a str,
    ) -> Futuro<'a, Result<ClaveTecnica, ErrorSecreto>> {
        Box::pin(async move {
            clave(
                self.claves
                    .get(referencia)
                    .ok_or(ErrorSecreto::Falta("clave técnica"))?,
            )
        })
    }
}

/// Proveedor según las variables `FE_SECRETOS` (`ninguno`, `archivos` con
/// `FE_SECRETOS_DIR`, o `vault` con `FE_SECRETOS_VAULT_URL`, `_MONTAJE`,
/// `_RUTA`, `_TOKEN_ARCHIVO`, `_CA_ARCHIVO`, `_PERMITIR_HTTP`). Lo usan la
/// API y el worker (aceptación tácita).
///
/// # Errors
/// Mensaje sin secretos.
pub fn desde_variables<F: Fn(&str) -> Option<String>>(
    b: &F,
) -> Result<std::sync::Arc<dyn ProveedorSecretos>, String> {
    let requerida = |k: &'static str| {
        b(k).filter(|v| !v.is_empty())
            .ok_or_else(|| format!("falta {k}"))
    };
    let booleano = |k: &'static str| matches!(b(k).as_deref(), Some("1" | "true" | "si" | "sí"));
    match b("FE_SECRETOS").as_deref().unwrap_or("ninguno") {
        "ninguno" => Ok(std::sync::Arc::new(SecretosMemoria::default())),
        "archivos" => Ok(std::sync::Arc::new(SecretosArchivos::nueva(PathBuf::from(
            requerida("FE_SECRETOS_DIR")?,
        )))),
        "vault" => {
            let anclas = match b("FE_SECRETOS_VAULT_CA_ARCHIVO") {
                Some(r) => fe_crypto::Certificado::desde_pem(
                    &std::fs::read_to_string(r).map_err(|_| "no se pudo leer la CA de Vault")?,
                )
                .map_err(|e| format!("CA de Vault: {e}"))?,
                None => Vec::new(),
            };
            Ok(std::sync::Arc::new(SecretosVaultKv {
                config: ConfigVaultKv {
                    url: requerida("FE_SECRETOS_VAULT_URL")?,
                    montaje: b("FE_SECRETOS_VAULT_MONTAJE").unwrap_or_else(|| "secret".into()),
                    ruta: b("FE_SECRETOS_VAULT_RUTA").unwrap_or_else(|| "fe".into()),
                    token_archivo: PathBuf::from(requerida("FE_SECRETOS_VAULT_TOKEN_ARCHIVO")?),
                    anclas_tls: anclas,
                    permitir_http: booleano("FE_SECRETOS_VAULT_PERMITIR_HTTP"),
                    timeout: std::time::Duration::from_secs(5),
                },
            }))
        }
        _ => Err("FE_SECRETOS debe ser ninguno, archivos o vault".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referencias() {
        assert!(referencia_valida("software-pruebas"));
        assert!(referencia_valida("rango.setp_1"));
        assert!(!referencia_valida("../etc"));
        assert!(!referencia_valida("a/b"));
        assert!(!referencia_valida("Mayus"));
        assert!(!referencia_valida("-inicio"));
        assert!(!referencia_valida(""));
    }

    #[tokio::test]
    async fn memoria() {
        let s = SecretosMemoria::default()
            .con_software("sw", "id-ficticio", "00000")
            .con_clave("r", "clave-ficticia");
        assert_eq!(
            s.software("sw").await.map(|x| x.software_id).ok(),
            Some("id-ficticio".into())
        );
        assert!(s.clave_tecnica("r").await.is_ok());
        assert!(s.clave_tecnica("otra").await.is_err());
    }

    #[tokio::test]
    async fn archivos_rechaza_referencias_peligrosas() {
        let s = SecretosArchivos::nueva(PathBuf::from("/nonexistent"));
        assert_eq!(
            s.clave_tecnica("../x").await.err(),
            Some(ErrorSecreto::Referencia)
        );
        assert!(matches!(
            s.clave_tecnica("x").await.err(),
            Some(ErrorSecreto::NoDisponible | ErrorSecreto::Falta(_))
        ));
    }
}
