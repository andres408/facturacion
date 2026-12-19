//! Contexto de emisión: lo que no está en el documento de dominio.

use fe_crypto::Ambiente;
use fe_domain::Identificacion;
use time::Date;

/// Resolución de numeración autorizada (`sts:InvoiceControl`, FAB02-FAB12).
/// Solo la usan las facturas: las notas no llevan `InvoiceControl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Numeracion {
    /// `sts:InvoiceAuthorization`: número de la resolución (solo dígitos).
    pub resolucion: String,
    /// `sts:AuthorizationPeriod/cbc:StartDate`.
    pub vigencia_desde: Date,
    /// `sts:AuthorizationPeriod/cbc:EndDate`.
    pub vigencia_hasta: Date,
    /// `sts:AuthorizedInvoices/sts:Prefix` (opcional). También va en
    /// `PartyLegalEntity/CorporateRegistrationScheme/cbc:ID` del emisor (FAJ50).
    pub prefijo: Option<String>,
    /// `sts:AuthorizedInvoices/sts:From`.
    pub desde: u64,
    /// `sts:AuthorizedInvoices/sts:To`.
    pub hasta: u64,
}

/// Periodo de facturación (`cac:InvoicePeriod`). Obligatorio en las notas
/// sin referencia a factura (`CustomizationID` 22 y 32, CAE01 / DAE01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Periodo {
    /// `cbc:StartDate`.
    pub inicio: Date,
    /// `cbc:EndDate`.
    pub fin: Date,
}

/// Datos de emisión que no pertenecen al documento de dominio.
///
/// La clave técnica y el PIN **no** están aquí: se pasan aparte, como
/// [`fe_crypto::ClaveTecnica`] y [`fe_crypto::PinSoftware`], para que el
/// contexto se pueda registrar o clonar sin exponerlos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoEmision {
    /// `cbc:ProfileExecutionID` y `cbc:UUID/@schemeID`.
    pub ambiente: Ambiente,
    /// `sts:SoftwareProvider/sts:SoftwareID`.
    pub software_id: String,
    /// `sts:SoftwareProvider/sts:ProviderID`: NIT (con DV) del proveedor del
    /// software. En software propio es el mismo facturador.
    pub proveedor: Identificacion,
    /// Numeración autorizada; obligatoria para facturas.
    pub numeracion: Option<Numeracion>,
    /// `cac:InvoicePeriod`; obligatorio en notas 22 y 32.
    pub periodo: Option<Periodo>,
}
