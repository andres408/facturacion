//! `fe-crypto`: CUFE/CUDE SHA-384 y `SoftwareSecurityCode` (anexo técnico
//! 1.9, §11.2 a §11.8). La canonicalización C14N, la firma XAdES-EPES y
//! WS-Security llegan en la Fase 3.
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

mod codigos;
mod error;
mod secreto;

pub use codigos::{
    Ambiente, DatosCufe, cude, cufe, software_security_code, texto_fecha, texto_hora,
};
pub use error::ErrorCrypto;
pub use secreto::{ClaveTecnica, PinSoftware};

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
