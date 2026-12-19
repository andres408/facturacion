//! `trait Signer`: la operación de firma detrás de una interfaz, para que la
//! llave privada **nunca** pase por el código de negocio.
//!
//! | Implementación | Dónde vive la llave | Uso |
//! | --- | --- | --- |
//! | [`FirmadorP12Local`] (feature `firma-local`) | memoria del proceso, leída de un `.p12` cifrado | solo desarrollo |
//! | [`FirmadorVaultTransit`] (feature `firma-vault`) | Vault Transit; el proceso nunca la ve | producción |
//! | PKCS#11 (`cryptoki`, pendiente) | HSM; el proceso nunca la ve | producción |
//!
//! El firmador recibe el **mensaje** a firmar (el `ds:SignedInfo` ya
//! canónico, que no contiene secretos) y devuelve la firma RSA PKCS#1 v1.5.
//! Cada implementación decide si firma el mensaje (llave local, mecanismo
//! `CKM_SHA256_RSA_PKCS` de PKCS#11) o solo su digest (Vault con
//! `prehashed=true`). También expone la cadena de certificados.
//!
//! # Bloqueo
//!
//! [`Signer::firmar`] es **bloqueante** (CPU o red). Desde `tokio` use
//! [`firmar_en_pool`], o `tokio::task::spawn_blocking` alrededor de la firma
//! completa del documento ([`crate::xades::firmar_async`]).
//!
//! # Plan PKCS#11 (tercera implementación)
//!
//! `FirmadorPkcs11` con `cryptoki`: abre una sesión de solo lectura con el PIN
//! del token en `SecretString` (leído de Vault), busca la llave privada por
//! `CKA_LABEL`/`CKA_ID` (no extraíble, `CKA_SENSITIVE`), lee el certificado
//! del mismo `CKA_ID` (y la cadena de un archivo o del token) y en
//! [`Signer::firmar`] llama `C_Sign` con `CKM_SHA256_RSA_PKCS` sobre el
//! mensaje. Un pool de sesiones (una por hilo del pool bloqueante) evita
//! abrir sesión por firma. Nada de este trait cambia.

use std::sync::Arc;

use crate::x509::{CadenaCertificados, ErrorCertificado};

/// Algoritmo de firma (política de firma §10.6, pág. 641; Regla-3, pág. 650).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgoritmoFirma {
    /// RSA PKCS#1 v1.5 con SHA-256 (recomendado; el que usa la DIAN en sus
    /// ejemplos).
    RsaSha256,
    /// RSA PKCS#1 v1.5 con SHA-384.
    RsaSha384,
    /// RSA PKCS#1 v1.5 con SHA-512.
    RsaSha512,
}

impl AlgoritmoFirma {
    /// URI de `ds:SignatureMethod`.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            Self::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            Self::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
        }
    }

    /// Desde la URI de `ds:SignatureMethod`.
    #[must_use]
    pub fn desde_uri(uri: &str) -> Option<Self> {
        [Self::RsaSha256, Self::RsaSha384, Self::RsaSha512]
            .into_iter()
            .find(|a| a.uri() == uri)
    }

    /// Nombre del hash en la API de Vault Transit.
    #[must_use]
    pub const fn hash_vault(self) -> &'static str {
        match self {
            Self::RsaSha256 => "sha2-256",
            Self::RsaSha384 => "sha2-384",
            Self::RsaSha512 => "sha2-512",
        }
    }

    pub(crate) fn verificacion(self) -> &'static aws_lc_rs::signature::RsaParameters {
        match self {
            Self::RsaSha256 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            Self::RsaSha384 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA384,
            Self::RsaSha512 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA512,
        }
    }

    #[cfg(any(feature = "firma-local", feature = "pruebas"))]
    pub(crate) fn firma(self) -> &'static dyn aws_lc_rs::signature::RsaEncoding {
        match self {
            Self::RsaSha256 => &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            Self::RsaSha384 => &aws_lc_rs::signature::RSA_PKCS1_SHA384,
            Self::RsaSha512 => &aws_lc_rs::signature::RSA_PKCS1_SHA512,
        }
    }

    /// Digest del mensaje con el hash del algoritmo.
    #[must_use]
    pub fn digest(self, mensaje: &[u8]) -> Vec<u8> {
        use sha2::Digest as _;
        match self {
            Self::RsaSha256 => sha2::Sha256::digest(mensaje).to_vec(),
            Self::RsaSha384 => sha2::Sha384::digest(mensaje).to_vec(),
            Self::RsaSha512 => sha2::Sha512::digest(mensaje).to_vec(),
        }
    }
}

/// Error de un firmador. Nunca incluye material de la llave, contraseñas ni
/// tokens, ni el cuerpo de respuestas remotas.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorFirmador {
    /// No se pudo leer el contenedor de la llave (ruta, permisos).
    #[error("no se pudo leer el contenedor de la llave")]
    Lectura,
    /// Contraseña incorrecta o contenedor PKCS#12 dañado.
    #[error("contenedor PKCS#12 inválido o contraseña incorrecta")]
    Contenedor,
    /// La llave no es RSA o no corresponde al certificado.
    #[error("llave privada inválida o no corresponde al certificado")]
    Llave,
    /// Certificado inválido.
    #[error("certificado: {0}")]
    Certificado(#[from] ErrorCertificado),
    /// La operación criptográfica falló.
    #[error("la operación de firma falló")]
    Operacion,
    /// Error de red o tiempo agotado con el servicio remoto.
    #[error("servicio de firma no disponible")]
    Red,
    /// El servicio remoto respondió con un estado HTTP de error.
    #[error("el servicio de firma respondió con estado {estado}")]
    Remoto {
        /// Estado HTTP.
        estado: u16,
    },
    /// Respuesta remota inesperada.
    #[error("respuesta inesperada del servicio de firma")]
    Respuesta,
    /// Configuración inválida (URL, nombre de llave).
    #[error("configuración del firmador inválida: {0}")]
    Configuracion(&'static str),
    /// Falló la tarea del pool bloqueante.
    #[error("la tarea de firma se interrumpió")]
    Tarea,
}

/// Firmador: devuelve la firma RSA PKCS#1 v1.5 de un mensaje y expone la
/// cadena de certificados. **Bloqueante.**
pub trait Signer: Send + Sync {
    /// Algoritmo con el que firma.
    fn algoritmo(&self) -> AlgoritmoFirma {
        AlgoritmoFirma::RsaSha256
    }

    /// Cadena: el certificado del firmante primero.
    fn cadena(&self) -> &CadenaCertificados;

    /// Firma `mensaje` (el `ds:SignedInfo` canónico).
    ///
    /// # Errors
    /// [`ErrorFirmador`].
    fn firmar(&self, mensaje: &[u8]) -> Result<Vec<u8>, ErrorFirmador>;
}

/// Ejecuta [`Signer::firmar`] en el pool bloqueante de `tokio`.
///
/// # Errors
/// [`ErrorFirmador`]; [`ErrorFirmador::Tarea`] si la tarea se cancela.
pub async fn firmar_en_pool(
    firmador: Arc<dyn Signer>,
    mensaje: Vec<u8>,
) -> Result<Vec<u8>, ErrorFirmador> {
    tokio::task::spawn_blocking(move || firmador.firmar(&mensaje))
        .await
        .map_err(|_| ErrorFirmador::Tarea)?
}

/// Firmador con una llave RSA en memoria (aws-lc-rs). Lo usan
/// [`FirmadorP12Local`] y las pruebas. Sin `Debug`; la llave vive en memoria
/// de aws-lc, que la borra (`OPENSSL_cleanse`) al liberarla.
#[cfg(any(feature = "firma-local", feature = "pruebas"))]
pub struct FirmadorMemoria {
    llave: aws_lc_rs::signature::RsaKeyPair,
    cadena: CadenaCertificados,
    algoritmo: AlgoritmoFirma,
}

#[cfg(any(feature = "firma-local", feature = "pruebas"))]
impl FirmadorMemoria {
    /// Crea el firmador desde una llave PKCS#8 (DER) y su cadena. La copia de
    /// la llave que recibe la borra el llamador (`Zeroizing`).
    ///
    /// # Errors
    /// [`ErrorFirmador::Llave`] si la llave no es RSA, es de menos de 2048
    /// bits o no corresponde al certificado del firmante.
    pub fn nuevo(
        pkcs8: &[u8],
        cadena: CadenaCertificados,
        algoritmo: AlgoritmoFirma,
    ) -> Result<Self, ErrorFirmador> {
        let llave = aws_lc_rs::signature::RsaKeyPair::from_pkcs8(pkcs8)
            .map_err(|_| ErrorFirmador::Llave)?;
        if llave.public_modulus_len() < 256 {
            return Err(ErrorFirmador::Llave);
        }
        let f = Self {
            llave,
            cadena,
            algoritmo,
        };
        // La llave debe corresponder al certificado: firma y verifica.
        let prueba = b"fe-crypto: prueba de correspondencia llave-certificado";
        let firma = f.firmar(prueba)?;
        if !f
            .cadena
            .firmante()
            .verificar_rsa(algoritmo, prueba, &firma)?
        {
            return Err(ErrorFirmador::Llave);
        }
        Ok(f)
    }
}

#[cfg(any(feature = "firma-local", feature = "pruebas"))]
impl Signer for FirmadorMemoria {
    fn algoritmo(&self) -> AlgoritmoFirma {
        self.algoritmo
    }

    fn cadena(&self) -> &CadenaCertificados {
        &self.cadena
    }

    fn firmar(&self, mensaje: &[u8]) -> Result<Vec<u8>, ErrorFirmador> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut firma = vec![0u8; self.llave.public_modulus_len()];
        self.llave
            .sign(self.algoritmo.firma(), &rng, mensaje, &mut firma)
            .map_err(|_| ErrorFirmador::Operacion)?;
        Ok(firma)
    }
}

#[cfg(feature = "firma-local")]
mod p12;
#[cfg(feature = "firma-local")]
pub use p12::FirmadorP12Local;

#[cfg(feature = "firma-vault")]
mod vault;
#[cfg(feature = "firma-vault")]
pub use vault::{ConfigVault, FirmadorVaultTransit};

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn uris_de_algoritmos() {
        for a in [
            AlgoritmoFirma::RsaSha256,
            AlgoritmoFirma::RsaSha384,
            AlgoritmoFirma::RsaSha512,
        ] {
            assert_eq!(AlgoritmoFirma::desde_uri(a.uri()), Some(a));
        }
        assert_eq!(
            AlgoritmoFirma::desde_uri("http://www.w3.org/2000/09/xmldsig#rsa-sha1"),
            None
        );
        assert_eq!(AlgoritmoFirma::RsaSha256.digest(b"abc").len(), 32);
        assert_eq!(AlgoritmoFirma::RsaSha512.hash_vault(), "sha2-512");
    }
}
