//! `fe-ubl`: generación y lectura de UBL 2.1 (anexo técnico 1.9 de la DIAN).
//!
//! - [`generar_factura`], [`generar_factura_contingencia`] (tipo 03),
//!   [`generar_nota_credito`], [`generar_nota_debito`]:
//!   XML en streaming con `quick_xml::Writer` sobre un `Vec<u8>` con capacidad
//!   reservada; sin DOM. Toman el documento ya calculado de `fe-domain` y un
//!   [`ContextoEmision`]; no recalculan ningún valor.
//! - [`leer::leer`]: lector mínimo sin DTD ni entidades externas (XXE).
//! - [`attached::generar_attached_document`]: contenedor `AttachedDocument`
//!   para el adquirente (anexo §6.4), firmado con el mismo `Signer`.
//! - [`verificar_cufe`]: recalcula el CUFE/CUDE desde el XML final y lo
//!   compara con `cbc:UUID`.
//!
//! # Estructura generada (anexo §6, tablas de cada documento)
//!
//! 1. `ext:UBLExtensions` con dos `ext:UBLExtension`:
//!    - el **primero** con `sts:DianExtensions`: `InvoiceControl` (solo
//!      facturas), `InvoiceSource`, `SoftwareProvider`, `SoftwareSecurityCode`,
//!      `AuthorizationProvider` (800197268, DV 4) y `QRCode`;
//!    - el **segundo** con un `ext:ExtensionContent` vacío ([`RANURA_FIRMA`]),
//!      donde [`XmlGenerado::firmar`] inserta el `ds:Signature` XAdES-EPES.
//!      **Nada debe tocar el XML después de firmarlo.**
//! 2. Encabezado: `UBLVersionID`, `CustomizationID`, `ProfileID`,
//!    `ProfileExecutionID`, `ID`, `UUID` (`CUFE-SHA384` / `CUDE-SHA384`),
//!    `IssueDate`, `IssueTime` (`-05:00`, sin fracciones), `DueDate`,
//!    `InvoiceTypeCode` / `CreditNoteTypeCode` (91), `Note`,
//!    `DocumentCurrencyCode`, `LineCountNumeric`, `InvoicePeriod`.
//! 3. Notas: `DiscrepancyResponse` y `BillingReference` (CUFE de la factura).
//! 4. Emisor y adquirente, medios de pago, anticipos, descuentos y cargos
//!    globales, `TaxTotal`, `WithholdingTaxTotal` (solo factura),
//!    `LegalMonetaryTotal` (`RequestedMonetaryTotal` en la nota débito).
//! 5. Líneas con un `TaxTotal` por impuesto en el **orden canónico** de
//!    `fe-domain` y `Price/BaseQuantity` = cantidad.
//!
//! El XML sale en forma canónica C14N 1.0 (ver `escritor.rs`): la firma
//! calcula el digest del documento sobre los bytes generados.
//!
//! # Formato de valores
//!
//! - Montos (totales, `TaxAmount`, `TaxableAmount`, `Amount`, `BaseAmount`,
//!   `PaidAmount`, precio de referencia): [`fe_domain::formato_monto`], con
//!   `currencyID` = `DocumentCurrencyCode`.
//! - Cantidades, `PriceAmount`, `Percent` y `PerUnitAmount`: el valor exacto
//!   con al menos 2 decimales (el anexo los admite con hasta 6, `p (0-6)`);
//!   **no** se redondean, para que `PriceAmount × BaseQuantity` siga
//!   cuadrando con FAV06.
//! - `MultiplierFactorNumeric`: máximo 2 decimales (FAQ06, FBE05, CBE05,
//!   `p (0-2)`). El porcentaje informado ya viene limitado por `fe-domain`;
//!   el de un descuento o cargo de valor fijo se calcula redondeado y es solo
//!   informativo (no reproduce `Amount`).
//!
//! # Logs
//!
//! Nunca registre el XML completo, la clave técnica ni el PIN: solo el CUFE,
//! el NIT del emisor, el estado y el código de error. [`XmlGenerado`] no
//! muestra el XML en `Debug`.
#![forbid(unsafe_code)]

pub mod attached;
mod contexto;
mod error;
mod escritor;
pub mod evento;
mod generar;
pub mod leer;
pub mod recepcion;
mod verificar;

pub use contexto::{ContextoEmision, Numeracion, Periodo};
pub use error::{ErrorLectura, ErrorUbl, ErrorVerificacion};
pub use fe_crypto::Ambiente;
pub use generar::{
    RANURA_FIRMA, TIPO_DOCUMENTO_TALONARIO, TalonarioOriginal, XmlFirmado, XmlGenerado,
    generar_factura, generar_factura_contingencia, generar_nota_credito, generar_nota_debito,
    generar_transcripcion_corregida,
};
pub use verificar::{
    CamposCufe, ESQUEMA_CUDE, ESQUEMA_CUFE, SecretoCufe, campos_cufe, verificar_cufe,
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
        assert_eq!(NOMBRE, "fe-ubl");
        assert!(!VERSION.is_empty());
    }
}
