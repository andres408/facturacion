//! Valores **declarados**: los totales tal como vienen en un XML ajeno (o en
//! un JSON recibido), sin garantía de que correspondan al cuerpo.
//!
//! Estos tipos tienen campos públicos y se pueden armar o alterar libremente;
//! por eso son distintos de los calculados ([`crate::Totales`] y compañía),
//! que solo produce [`crate::calcular`]. Se revisan con
//! [`crate::validar_totales`]. Para revisar un documento propio:
//! `validar_totales(&DocumentoDeclarado::from(&doc))`.

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::calculo::{Documento, Subtotal, TotalTributo, Totales, TotalesLinea};
use crate::catalogos::Tributo;
use crate::documento::{Cuerpo, Tarifa};

/// `TaxSubtotal` declarado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtotalDeclarado {
    /// Tributo.
    pub tributo: Tributo,
    /// Tarifa.
    pub tarifa: Tarifa,
    /// `cbc:TaxableAmount` (porcentual) o unidades gravadas (nominal).
    pub base: Decimal,
    /// `cbc:TaxAmount`.
    pub valor: Decimal,
}

/// `TaxTotal` (o `WithholdingTaxTotal`) declarado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotalTributoDeclarado {
    /// Tributo.
    pub tributo: Tributo,
    /// `cbc:TaxAmount`.
    pub valor: Decimal,
    /// Subtotales.
    pub subtotales: Vec<SubtotalDeclarado>,
}

/// Valores declarados de una línea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotalesLineaDeclarados {
    /// `cbc:LineExtensionAmount`.
    pub valor: Decimal,
    /// `Amount` de cada descuento/cargo, alineado con `Linea::descuentos_cargos`.
    pub descuentos_cargos: Vec<Decimal>,
    /// `TaxTotal` de la línea en el orden del XML, alineado con `Linea::impuestos`.
    pub impuestos: Vec<SubtotalDeclarado>,
    /// Aporte declarado a `TaxExclusiveAmount` (informativo: FAU04 se revisa
    /// con el primer elemento de `impuestos`).
    pub base_imponible: Decimal,
}

/// Totales declarados (`LegalMonetaryTotal` / `RequestedMonetaryTotal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotalesDeclarados {
    /// Por línea.
    pub lineas: Vec<TotalesLineaDeclarados>,
    /// Descuentos y cargos globales.
    pub descuentos_cargos: Vec<Decimal>,
    /// `TaxTotal` de cabecera.
    pub impuestos: Vec<TotalTributoDeclarado>,
    /// `WithholdingTaxTotal`.
    pub retenciones: Vec<TotalTributoDeclarado>,
    /// `LineExtensionAmount`.
    pub valor_bruto: Decimal,
    /// `TaxExclusiveAmount`.
    pub base_imponible: Decimal,
    /// `TaxInclusiveAmount`.
    pub total_con_impuestos: Decimal,
    /// `AllowanceTotalAmount`.
    pub total_descuentos: Decimal,
    /// `ChargeTotalAmount`.
    pub total_cargos: Decimal,
    /// `PrepaidAmount`.
    pub total_anticipos: Decimal,
    /// `PayableRoundingAmount`.
    pub redondeo: Decimal,
    /// `PayableAmount`.
    pub total_a_pagar: Decimal,
}

/// Cuerpo con totales declarados, para [`crate::validar_totales`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentoDeclarado {
    /// Entrada (con los impuestos de cada línea en el orden declarado).
    pub cuerpo: Cuerpo,
    /// Totales declarados.
    pub totales: TotalesDeclarados,
}

impl From<&Subtotal> for SubtotalDeclarado {
    fn from(s: &Subtotal) -> Self {
        Self {
            tributo: s.tributo(),
            tarifa: s.tarifa(),
            base: s.base(),
            valor: s.valor(),
        }
    }
}

impl From<&TotalTributo> for TotalTributoDeclarado {
    fn from(t: &TotalTributo) -> Self {
        Self {
            tributo: t.tributo(),
            valor: t.valor(),
            subtotales: t.subtotales().iter().map(Into::into).collect(),
        }
    }
}

impl From<&TotalesLinea> for TotalesLineaDeclarados {
    fn from(l: &TotalesLinea) -> Self {
        Self {
            valor: l.valor(),
            descuentos_cargos: l.descuentos_cargos().to_vec(),
            impuestos: l.impuestos().iter().map(Into::into).collect(),
            base_imponible: l.base_imponible(),
        }
    }
}

impl From<&Totales> for TotalesDeclarados {
    fn from(t: &Totales) -> Self {
        Self {
            lineas: t.lineas().iter().map(Into::into).collect(),
            descuentos_cargos: t.descuentos_cargos().to_vec(),
            impuestos: t.impuestos().iter().map(Into::into).collect(),
            retenciones: t.retenciones().iter().map(Into::into).collect(),
            valor_bruto: t.valor_bruto(),
            base_imponible: t.base_imponible(),
            total_con_impuestos: t.total_con_impuestos(),
            total_descuentos: t.total_descuentos(),
            total_cargos: t.total_cargos(),
            total_anticipos: t.total_anticipos(),
            redondeo: t.redondeo(),
            total_a_pagar: t.total_a_pagar(),
        }
    }
}

impl From<&Documento> for DocumentoDeclarado {
    fn from(d: &Documento) -> Self {
        Self {
            cuerpo: d.cuerpo().clone(),
            totales: d.totales().into(),
        }
    }
}
