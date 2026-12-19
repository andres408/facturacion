//! Contenido calculable de un documento: líneas, impuestos, descuentos y
//! cargos, retenciones, anticipos y medios de pago.
//!
//! Estos tipos son la **entrada** del cálculo ([`crate::calcular`]); los
//! valores resultantes viven en [`crate::Totales`].

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use time::Date;

use crate::catalogos::{
    CodigoDescuentoCargo, CodigoMedioPago, FormaPago, TipoPrecioReferencia, Tributo, UnidadMedida,
};
use crate::error::{ErrorDominio, Ubicacion};
use crate::redondeo::MAX_DECIMALES_ENTRADA;

/// Valor absoluto máximo admitido: 15 dígitos enteros (anexo: `0-15 p (0-6)`).
const LIMITE_ENTERO: Decimal = Decimal::from_parts(0xA4C6_8000, 0x0003_8D7E, 0, false, 0); // 10^15

/// Descuento o cargo (`cbc:ChargeIndicator` false / true).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaseDescuentoCargo {
    /// `ChargeIndicator = false`.
    Descuento,
    /// `ChargeIndicator = true`.
    Cargo,
}

/// Cómo se determina el valor de un descuento o cargo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValorDescuentoCargo {
    /// `Amount = round(base × porcentaje / 100)`.
    Porcentaje {
        /// `cbc:MultiplierFactorNumeric`, 0 a 100, máximo 2 decimales
        /// (FAQ06, FBE05, CBE05: `p (0-2)`).
        porcentaje: Decimal,
        /// `cbc:BaseAmount`. Si falta: precio × cantidad en una línea, o
        /// `LineExtensionAmount` del documento en un descuento/cargo global.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<Decimal>,
    },
    /// Valor fijo informado por el emisor (se redondea a 2 decimales).
    Fijo {
        /// `cbc:Amount`.
        valor: Decimal,
        /// `cbc:BaseAmount` (por defecto, como en [`ValorDescuentoCargo::Porcentaje`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<Decimal>,
    },
}

/// Descuento o cargo de línea o global (`cac:AllowanceCharge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescuentoCargo {
    /// Descuento o cargo.
    pub clase: ClaseDescuentoCargo,
    /// `cbc:AllowanceChargeReasonCode` (§13.3.8): `00`/`01` descuentos, `02`/`03` cargos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codigo: Option<CodigoDescuentoCargo>,
    /// `cbc:AllowanceChargeReason`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
    /// Valor.
    pub valor: ValorDescuentoCargo,
}

impl DescuentoCargo {
    /// `true` si es un cargo.
    #[must_use]
    pub const fn es_cargo(&self) -> bool {
        matches!(self.clase, ClaseDescuentoCargo::Cargo)
    }

    /// Base informada explícitamente (`cbc:BaseAmount`).
    #[must_use]
    pub const fn base_informada(&self) -> Option<Decimal> {
        match &self.valor {
            ValorDescuentoCargo::Porcentaje { base, .. }
            | ValorDescuentoCargo::Fijo { base, .. } => *base,
        }
    }

    fn validar(&self, u: Ubicacion) -> Result<(), ErrorDominio> {
        if let Some(c) = self.codigo
            && c.es_cargo() != self.es_cargo()
        {
            return Err(ErrorDominio::CodigoDescuentoCargoIncoherente { ubicacion: u });
        }
        match &self.valor {
            ValorDescuentoCargo::Porcentaje { porcentaje, base } => {
                porcentaje_valido(*porcentaje, u)?;
                // FAQ06 / FBE05 / CBE05 (págs. 73, 94 y 176): `p (0-2)`.
                if porcentaje.normalize().scale() > 2 {
                    return Err(ErrorDominio::PorcentajeDescuentoConDemasiadosDecimales {
                        ubicacion: u,
                        valor: *porcentaje,
                    });
                }
                if let Some(b) = base {
                    monto(*b, u, "AllowanceCharge/BaseAmount")?;
                }
            }
            ValorDescuentoCargo::Fijo { valor, base } => {
                monto(*valor, u, "AllowanceCharge/Amount")?;
                if let Some(b) = base {
                    monto(*b, u, "AllowanceCharge/BaseAmount")?;
                }
            }
        }
        Ok(())
    }
}

/// Tarifa de un impuesto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tarifa {
    /// `cbc:Percent` (0 a 100). `TaxAmount = TaxableAmount × Percent / 100`
    /// (ICA: `/ 1000`, ver [`Tributo::divisor_tarifa`]).
    Porcentaje(Decimal),
    /// Valor fijo por unidad (`cbc:PerUnitAmount`), por ejemplo INC bolsas.
    /// `TaxAmount = PerUnitAmount × InvoicedQuantity` (FAX07).
    Nominal {
        /// `cbc:PerUnitAmount`.
        valor_unitario: Decimal,
    },
}

/// Impuesto aplicado a una línea (`InvoiceLine/cac:TaxTotal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Impuesto {
    /// Tributo (§13.2.2). No puede ser una retención.
    pub tributo: Tributo,
    /// Tarifa.
    pub tarifa: Tarifa,
    /// Base gravable explícita (`cbc:TaxableAmount`, FAX05: "es responsabilidad
    /// del emisor"). Si falta: `LineExtensionAmount`, o el valor comercial en
    /// muestras gratis. Ignorada en tarifas nominales.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_gravable: Option<Decimal>,
}

/// Precio de referencia de una muestra gratis o regalo (`cac:PricingReference`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuestraGratis {
    /// `cbc:PriceTypeCode`.
    pub tipo: TipoPrecioReferencia,
    /// `AlternativeConditionPrice/cbc:PriceAmount`: valor comercial de la
    /// línea; es la base gravable por defecto (FAX05).
    pub valor: Decimal,
}

/// Línea del documento (`cac:InvoiceLine`, `CreditNoteLine`, `DebitNoteLine`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Linea {
    /// `cac:Item/cbc:Description`.
    pub descripcion: String,
    /// `cbc:InvoicedQuantity`, mayor que cero.
    pub cantidad: Decimal,
    /// `@unitCode`.
    pub unidad: UnidadMedida,
    /// `cac:Price/cbc:PriceAmount`: precio por unidad. El XML debe emitir
    /// `BaseQuantity = cantidad` (ver FAV06 en la documentación del crate).
    pub precio_unitario: Decimal,
    /// Descuentos y cargos de la línea.
    #[serde(default)]
    pub descuentos_cargos: Vec<DescuentoCargo>,
    /// Impuestos de la línea (un tributo a lo sumo una vez). Vacío = excluido.
    #[serde(default)]
    pub impuestos: Vec<Impuesto>,
    /// Muestra gratis: `LineExtensionAmount = 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub muestra_gratis: Option<MuestraGratis>,
}

impl Linea {
    fn validar(&self, u: Ubicacion) -> Result<(), ErrorDominio> {
        rango(self.cantidad, u, "InvoicedQuantity")?;
        if self.cantidad <= Decimal::ZERO {
            return Err(ErrorDominio::CantidadNoPositiva { ubicacion: u });
        }
        monto(self.precio_unitario, u, "PriceAmount")?;
        if let Some(m) = &self.muestra_gratis {
            monto(m.valor, u, "PricingReference/PriceAmount")?;
        }
        for dc in &self.descuentos_cargos {
            dc.validar(u)?;
        }
        for (i, imp) in self.impuestos.iter().enumerate() {
            let t = imp.tributo;
            if t.es_retencion() {
                return Err(ErrorDominio::TributoEnGrupoIncorrecto {
                    ubicacion: u,
                    tributo: t,
                });
            }
            if self.impuestos.iter().take(i).any(|o| o.tributo == t) {
                return Err(ErrorDominio::TributoRepetido {
                    ubicacion: u,
                    tributo: t,
                });
            }
            let nominal = matches!(imp.tarifa, Tarifa::Nominal { .. });
            if t.requiere_formula_especial() || (t == Tributo::Icl && nominal) {
                return Err(ErrorDominio::TributoNoSoportado {
                    ubicacion: u,
                    tributo: t,
                });
            }
            if (t.es_nominal() && !nominal) || (t.es_porcentual() && nominal) {
                return Err(ErrorDominio::TarifaIncompatible {
                    ubicacion: u,
                    tributo: t,
                });
            }
            match imp.tarifa {
                Tarifa::Porcentaje(p) => tarifa_valida(t, p, u)?,
                Tarifa::Nominal { valor_unitario } => monto(valor_unitario, u, "PerUnitAmount")?,
            }
            if let Some(b) = imp.base_gravable {
                monto(b, u, "TaxableAmount")?;
            }
        }
        Ok(())
    }
}

/// Retención en la fuente (`cac:WithholdingTaxTotal`). Se informa, pero no
/// afecta `LegalMonetaryTotal` (anexo §11.9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retencion {
    /// ReteIVA (`05`), ReteRenta (`06`) o ReteICA (`07`).
    pub tributo: Tributo,
    /// `cbc:Percent` (ReteICA por mil).
    pub porcentaje: Decimal,
    /// `cbc:TaxableAmount`.
    pub base: Decimal,
}

impl Retencion {
    fn validar(&self) -> Result<(), ErrorDominio> {
        let u = Ubicacion::Documento;
        if !self.tributo.es_retencion() {
            return Err(ErrorDominio::TributoEnGrupoIncorrecto {
                ubicacion: u,
                tributo: self.tributo,
            });
        }
        tarifa_valida(self.tributo, self.porcentaje, u)?;
        monto(self.base, u, "WithholdingTaxTotal/TaxableAmount")
    }
}

/// Anticipo (`cac:PrepaidPayment`). Informativo: suma en `PrepaidAmount` pero
/// **no** resta de `PayableAmount` (anexo §11.9.2, desde la versión 1.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anticipo {
    /// `cbc:PaidAmount`.
    pub valor: Decimal,
    /// `cbc:ReceivedDate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fecha: Option<Date>,
}

/// Medio de pago (`cac:PaymentMeans`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MedioPago {
    /// `cbc:ID`: contado o crédito.
    pub forma: FormaPago,
    /// `cbc:PaymentMeansCode`.
    pub medio: CodigoMedioPago,
    /// `cbc:PaymentDueDate`; obligatoria a crédito.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vencimiento: Option<Date>,
}

impl MedioPago {
    /// # Errors
    /// [`ErrorDominio::VencimientoFaltante`] si es a crédito sin vencimiento.
    pub fn validar(&self) -> Result<(), ErrorDominio> {
        if self.forma == FormaPago::Credito && self.vencimiento.is_none() {
            return Err(ErrorDominio::VencimientoFaltante);
        }
        Ok(())
    }
}

/// Parte calculable de una factura o nota.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Cuerpo {
    /// Líneas (al menos una).
    pub lineas: Vec<Linea>,
    /// Descuentos y cargos globales (`Invoice/cac:AllowanceCharge`).
    #[serde(default)]
    pub descuentos_cargos: Vec<DescuentoCargo>,
    /// Retenciones (informativas).
    #[serde(default)]
    pub retenciones: Vec<Retencion>,
    /// Anticipos (informativos).
    #[serde(default)]
    pub anticipos: Vec<Anticipo>,
    /// `cbc:PayableRoundingAmount` (puede ser negativo). Por defecto 0.
    #[serde(default)]
    pub redondeo: Decimal,
}

impl Cuerpo {
    /// Valida las reglas de dominio que no dependen del cálculo.
    ///
    /// # Errors
    /// El primer [`ErrorDominio`] encontrado.
    pub fn validar(&self) -> Result<(), ErrorDominio> {
        if self.lineas.is_empty() {
            return Err(ErrorDominio::SinLineas);
        }
        for (i, l) in self.lineas.iter().enumerate() {
            l.validar(Ubicacion::Linea(i.saturating_add(1)))?;
        }
        for dc in &self.descuentos_cargos {
            dc.validar(Ubicacion::Documento)?;
        }
        for r in &self.retenciones {
            r.validar()?;
        }
        for a in &self.anticipos {
            monto(a.valor, Ubicacion::Documento, "PrepaidPayment/PaidAmount")?;
        }
        rango(self.redondeo, Ubicacion::Documento, "PayableRoundingAmount")?;
        // La XPath de FAU14 no suma PayableRoundingAmount: solo cabe dentro de
        // la holgura de ±2.00 (§5.2.1.1).
        if self.redondeo.abs() > crate::validacion::HOLGURA {
            return Err(ErrorDominio::RedondeoExcesivo {
                valor: self.redondeo,
            });
        }
        Ok(())
    }
}

/// Valida rango (15 enteros, 6 decimales).
pub(crate) fn rango(v: Decimal, u: Ubicacion, campo: &'static str) -> Result<(), ErrorDominio> {
    if v.abs() >= LIMITE_ENTERO || v.normalize().scale() > MAX_DECIMALES_ENTRADA {
        return Err(ErrorDominio::FueraDeRango {
            ubicacion: u,
            campo,
        });
    }
    Ok(())
}

/// Valida rango y no negatividad de un monto.
pub(crate) fn monto(v: Decimal, u: Ubicacion, campo: &'static str) -> Result<(), ErrorDominio> {
    rango(v, u, campo)?;
    if v.is_sign_negative() && !v.is_zero() {
        return Err(ErrorDominio::MontoNegativo {
            ubicacion: u,
            campo,
            valor: v,
        });
    }
    Ok(())
}

/// Porcentaje válido y, en ICA y ReteICA, con máximo 2 decimales (§13.2.2 (***)).
fn tarifa_valida(t: Tributo, p: Decimal, u: Ubicacion) -> Result<(), ErrorDominio> {
    porcentaje_valido(p, u)?;
    if matches!(t, Tributo::Ica | Tributo::ReteIca) && p.normalize().scale() > 2 {
        return Err(ErrorDominio::TarifaConDemasiadosDecimales {
            ubicacion: u,
            tributo: t,
        });
    }
    Ok(())
}

fn porcentaje_valido(p: Decimal, u: Ubicacion) -> Result<(), ErrorDominio> {
    if p < Decimal::ZERO
        || p > Decimal::ONE_HUNDRED
        || p.normalize().scale() > MAX_DECIMALES_ENTRADA
    {
        return Err(ErrorDominio::PorcentajeFueraDeRango {
            ubicacion: u,
            valor: p,
        });
    }
    Ok(())
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn limite_entero_es_diez_a_la_quince() {
        assert_eq!(LIMITE_ENTERO, Decimal::from(1_000_000_000_000_000_i64));
    }

    #[test]
    fn rango_y_monto() {
        let u = Ubicacion::Documento;
        assert!(rango(Decimal::new(99_999_999_999_999_999, 2), u, "x").is_ok());
        assert!(rango(Decimal::from(1_000_000_000_000_000_i64), u, "x").is_err());
        assert!(rango(Decimal::new(1, 7), u, "x").is_err());
        assert!(
            rango(Decimal::new(10, 7), u, "x").is_ok(),
            "1.0e-6 normalizado tiene 6 decimales"
        );
        assert!(monto(Decimal::new(-1, 2), u, "x").is_err());
        assert!(monto(Decimal::new(0, 2), u, "x").is_ok());
    }

    #[test]
    fn porcentajes() {
        let u = Ubicacion::Documento;
        assert!(porcentaje_valido(Decimal::ZERO, u).is_ok());
        assert!(porcentaje_valido(Decimal::ONE_HUNDRED, u).is_ok());
        assert!(porcentaje_valido(Decimal::new(10001, 2), u).is_err());
        assert!(porcentaje_valido(Decimal::NEGATIVE_ONE, u).is_err());
    }

    #[test]
    fn medio_pago_credito_requiere_vencimiento() {
        let m = MedioPago {
            forma: FormaPago::Credito,
            medio: CodigoMedioPago::try_from("10").unwrap(),
            vencimiento: None,
        };
        assert_eq!(m.validar(), Err(ErrorDominio::VencimientoFaltante));
    }
}
