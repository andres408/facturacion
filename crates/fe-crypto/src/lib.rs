//! `fe-crypto`: CUFE/CUDE SHA-384 y `SoftwareSecurityCode` (anexo técnico
//! 1.9, §11.2 a §11.8), canonicalización C14N ([`c14n`]), firma XAdES-EPES
//! ([`xades`]), WS-Security ([`wss`]), certificados ([`x509`]) y el
//! [`firmador::Signer`] detrás del que vive la llave ([`firmador`]).
//!
//! # Features
//!
//! | Feature | Contenido | Por defecto |
//! | --- | --- | --- |
//! | `firma-local` | [`firmador::FirmadorP12Local`] (`.p12`, solo desarrollo) | no |
//! | `firma-vault` | [`firmador::FirmadorVaultTransit`] (Vault Transit) | no |
//! | `pruebas` | PKI de prueba en memoria (`pruebas::PkiPruebas`) | no; solo pruebas |
//!
//! # Cadenas (anexo 1.9)
//!
//! | Código | Fórmula | Página |
//! | --- | --- | --- |
//! | CUFE | `SHA-384(NumFac + FecFac + HorFac + ValFac + "01" + ValIVA + "04" + ValINC + "03" + ValICA + ValTot + NitOFE + NumAdq + ClTec + TipoAmbiente)` | 655-658 |
//! | CUDE (notas, factura tipo 03) | igual, con el **PIN del software** en lugar de `ClTec` | 660-670 |
//! | `SoftwareSecurityCode` | `SHA-384(SoftwareID + PIN + NúmeroDocumento)` | 677-678 |
//!
//! - Resultado en hexadecimal **minúsculo** (96 caracteres).
//! - Montos con [`fe_domain::formato_cufe`]: 2 decimales truncados, punto
//!   decimal, sin separador de miles (§11.2, pág. 655-656).
//! - `FecFac` = `AAAA-MM-DD`; `HorFac` = `HH:MM:SS-05:00` (con zona, sin
//!   fracciones), tal como [`fe_domain::FechaHora`].
//! - `NitOFE` y `NumAdq` sin DV, puntos ni guiones.
//!
//! # Secretos
//!
//! La clave técnica ([`ClaveTecnica`]) y el PIN ([`PinSoftware`]) viven en
//! [`secrecy::SecretString`]: no implementan `Debug`, `Display`, `Clone` ni
//! serde, y se borran de memoria al soltarlos. La cadena del CUFE **nunca**
//! se arma en memoria con el secreto: cada parte se pasa directamente al
//! hasher, cuyo estado se borra al soltarlo (`sha2/zeroize`). Para pruebas y
//! diagnóstico solo existe [`DatosCufe::cadena_publica`], que omite el secreto.
//!
//! **Nunca** registre en logs la clave técnica, el PIN ni el XML completo.
#![forbid(unsafe_code)]

pub mod c14n;
mod codigos;
mod error;
pub mod firmador;
#[cfg(feature = "pruebas")]
pub mod pruebas;
mod secreto;
pub mod wss;
pub mod x509;
pub mod xades;

pub use codigos::{
    Ambiente, DatosCudeEvento, DatosCufe, cude, cude_evento, cufe, software_security_code,
    texto_fecha, texto_hora,
};
pub use error::ErrorCrypto;
pub use firmador::{AlgoritmoFirma, ErrorFirmador, Signer};
pub use secreto::{ClaveTecnica, PinSoftware};
pub use x509::{AnclaConfianza, CadenaCertificados, Certificado, Crl, ErrorCertificado};
pub use xades::{
    ErrorFirma, FirmaVerificada, ModoDigest, OpcionesFirma, OpcionesVerificacion, RolFirmante,
    firmar_async, firmar_enveloped, verificar_firma, verificar_firma_con,
};

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-crypto");
        assert!(!VERSION.is_empty());
    }
}
