//! Recalcula el CUFE/CUDE desde el XML **final** y lo compara con `cbc:UUID`
//! (checklist: "CUFE/CUDE recalculado desde el XML final coincide con
//! `cbc:UUID`").
//!
//! Se leen los mismos XPath que la DIAN (§11.2.2, pág. 658-659; §11.4.4 y
//! §11.4.6, pág. 666-670):
//!
//! | Campo | XPath |
//! | --- | --- |
//! | `NumFac` | `/*/cbc:ID` |
//! | `FecFac`, `HorFac` | `/*/cbc:IssueDate`, `/*/cbc:IssueTime` |
//! | `ValFac` | `/*/cac:LegalMonetaryTotal/cbc:LineExtensionAmount` (ND: `RequestedMonetaryTotal`) |
//! | `ValImp1..3` | `/*/cac:TaxTotal[TaxSubtotal/TaxCategory/TaxScheme/ID = 01, 04, 03]/cbc:TaxAmount` |
//! | `ValTot` | `.../cbc:PayableAmount` |
//! | `NitOFE`, `NumAdq` | `AccountingSupplierParty` / `AccountingCustomerParty` `/cac:Party/cac:PartyTaxScheme/cbc:CompanyID` |
//! | `TipoAmbiente` | `/*/cbc:ProfileExecutionID` |
//!
//! Si hay más de un `TaxTotal` de cabecera del mismo tributo se suman (los
//! XML de este generador traen uno por tributo).

use std::str::FromStr;

use fe_crypto::{Ambiente, ClaveTecnica, DatosCufe, PinSoftware, cude, cufe};
use fe_domain::{Cufe, FechaHora};
use rust_decimal::Decimal;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::ErrorVerificacion;
use crate::leer::{Nodo, leer};

/// `schemeName` del CUFE.
pub const ESQUEMA_CUFE: &str = "CUFE-SHA384";
/// `schemeName` del CUDE.
pub const ESQUEMA_CUDE: &str = "CUDE-SHA384";

/// Campos de la cadena del CUFE/CUDE leídos de un XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CamposCufe {
    /// Raíz: `Invoice`, `CreditNote` o `DebitNote`.
    pub raiz: String,
    /// `cbc:ID`.
    pub numero: String,
    /// `cbc:IssueDate` + `cbc:IssueTime`.
    pub emision: FechaHora,
    /// `LineExtensionAmount`.
    pub valor_bruto: Decimal,
    /// IVA (`01`).
    pub iva: Decimal,
    /// INC (`04`).
    pub inc: Decimal,
    /// ICA (`03`).
    pub ica: Decimal,
    /// `PayableAmount`.
    pub total: Decimal,
    /// `NitOFE`.
    pub nit_emisor: String,
    /// `NumAdq`.
    pub num_adquirente: String,
    /// `cbc:ProfileExecutionID`.
    pub ambiente: Ambiente,
    /// `cbc:UUID`.
    pub uuid: String,
    /// `cbc:UUID/@schemeName`.
    pub esquema: String,
}

impl CamposCufe {
    /// Vista para `fe_crypto`.
    #[must_use]
    pub fn datos(&self) -> DatosCufe<'_> {
        DatosCufe {
            numero: &self.numero,
            emision: self.emision,
            valor_bruto: self.valor_bruto,
            iva: self.iva,
            inc: self.inc,
            ica: self.ica,
            total: self.total,
            nit_emisor: &self.nit_emisor,
            num_adquirente: &self.num_adquirente,
            ambiente: self.ambiente,
        }
    }
}

fn texto<'a>(
    n: &'a Nodo,
    ruta: &[&str],
    campo: &'static str,
) -> Result<&'a str, ErrorVerificacion> {
    match n.texto_en(ruta) {
        Some(t) if !t.is_empty() => Ok(t),
        _ => Err(ErrorVerificacion::CampoFaltante { campo }),
    }
}

fn decimal(n: &Nodo, ruta: &[&str], campo: &'static str) -> Result<Decimal, ErrorVerificacion> {
    Decimal::from_str(texto(n, ruta, campo)?)
        .map_err(|_| ErrorVerificacion::CampoInvalido { campo })
}

/// Extrae los campos de la cadena del CUFE/CUDE.
///
/// # Errors
/// [`ErrorVerificacion`] si falta un campo o no tiene el formato esperado.
pub fn campos_cufe(raiz: &Nodo) -> Result<CamposCufe, ErrorVerificacion> {
    let totales = match raiz.nombre.as_str() {
        "Invoice" | "CreditNote" => "LegalMonetaryTotal",
        "DebitNote" => "RequestedMonetaryTotal",
        _ => return Err(ErrorVerificacion::RaizDesconocida),
    };
    let fecha = texto(raiz, &["IssueDate"], "IssueDate")?;
    let hora = texto(raiz, &["IssueTime"], "IssueTime")?;
    // HorFac va con zona y sin fracciones (FAD10).
    if hora.contains('.') {
        return Err(ErrorVerificacion::CampoInvalido { campo: "IssueTime" });
    }
    let instante = OffsetDateTime::parse(&format!("{fecha}T{hora}"), &Rfc3339)
        .map_err(|_| ErrorVerificacion::CampoInvalido { campo: "IssueTime" })?;
    let emision = FechaHora::nueva(instante)
        .map_err(|_| ErrorVerificacion::CampoInvalido { campo: "IssueTime" })?;

    let mut impuestos = [Decimal::ZERO; 3];
    for tt in raiz.todos("TaxTotal") {
        let codigo = tt
            .texto_en(&["TaxSubtotal", "TaxCategory", "TaxScheme", "ID"])
            .unwrap_or_default();
        let i = match codigo {
            "01" => 0,
            "04" => 1,
            "03" => 2,
            _ => continue,
        };
        let v = decimal(tt, &["TaxAmount"], "TaxTotal/TaxAmount")?;
        if let Some(acc) = impuestos.get_mut(i) {
            *acc = acc.checked_add(v).ok_or(ErrorVerificacion::CampoInvalido {
                campo: "TaxTotal/TaxAmount",
            })?;
        }
    }
    let [iva, inc, ica] = impuestos;

    let perfil = texto(raiz, &["ProfileExecutionID"], "ProfileExecutionID")?;
    let ambiente = Ambiente::desde_codigo(perfil).ok_or(ErrorVerificacion::CampoInvalido {
        campo: "ProfileExecutionID",
    })?;
    let uuid = raiz
        .ruta(&["UUID"])
        .ok_or(ErrorVerificacion::CampoFaltante { campo: "UUID" })?;
    if uuid.atributo("schemeID") != Some(perfil) {
        return Err(ErrorVerificacion::AmbienteInconsistente);
    }

    Ok(CamposCufe {
        raiz: raiz.nombre.clone(),
        numero: texto(raiz, &["ID"], "ID")?.to_owned(),
        emision,
        valor_bruto: decimal(
            raiz,
            &[totales, "LineExtensionAmount"],
            "LineExtensionAmount",
        )?,
        iva,
        inc,
        ica,
        total: decimal(raiz, &[totales, "PayableAmount"], "PayableAmount")?,
        nit_emisor: texto(
            raiz,
            &[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ],
            "AccountingSupplierParty/CompanyID",
        )?
        .to_owned(),
        num_adquirente: texto(
            raiz,
            &[
                "AccountingCustomerParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ],
            "AccountingCustomerParty/CompanyID",
        )?
        .to_owned(),
        ambiente,
        uuid: uuid.texto.clone(),
        esquema: uuid.atributo("schemeName").unwrap_or_default().to_owned(),
    })
}

/// Secreto con el que se verifica el código.
pub enum SecretoCufe<'a> {
    /// CUFE (factura de venta 01, 02, 04): clave técnica.
    ClaveTecnica(&'a ClaveTecnica),
    /// CUDE (notas, factura tipo 03): PIN del software.
    Pin(&'a PinSoftware),
}

/// Recalcula el CUFE/CUDE de `xml` y lo compara con `cbc:UUID`.
///
/// Comprueba además que `UUID/@schemeID` = `ProfileExecutionID` y que
/// `UUID/@schemeName` corresponde al secreto (`CUFE-SHA384` con la clave
/// técnica, `CUDE-SHA384` con el PIN). Devuelve el código verificado.
///
/// # Errors
/// [`ErrorVerificacion::NoCoincide`] si el código no coincide, o cualquier
/// error de lectura o de formato.
pub fn verificar_cufe(xml: &str, secreto: SecretoCufe<'_>) -> Result<Cufe, ErrorVerificacion> {
    let raiz = leer(xml)?;
    let campos = campos_cufe(&raiz)?;
    let (esperado, calculado) = match secreto {
        SecretoCufe::ClaveTecnica(c) => (ESQUEMA_CUFE, cufe(&campos.datos(), c)?),
        SecretoCufe::Pin(p) => (ESQUEMA_CUDE, cude(&campos.datos(), p)?),
    };
    if campos.esquema != esperado {
        return Err(ErrorVerificacion::EsquemaInconsistente {
            esperado,
            declarado: campos.esquema,
        });
    }
    if campos.uuid != calculado.as_str() {
        return Err(ErrorVerificacion::NoCoincide {
            declarado: campos.uuid,
            calculado: calculado.as_str().to_owned(),
        });
    }
    Ok(calculado)
}
