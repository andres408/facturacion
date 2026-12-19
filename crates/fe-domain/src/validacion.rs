//! Verificación de totales declarados con las holguras del anexo 1.9.
//!
//! [`validar_totales`] revisa un [`DocumentoDeclarado`] cuyos totales pueden
//! venir de un XML ajeno: compara cada valor declarado con lo que exige su regla,
//! usando los demás valores declarados (como el validador de la DIAN) y la
//! holgura de §5.2.1.1 (±2.00) o §5.2.1.2 (±5.00 en `TaxAmount` de IVA).
//!
//! El generador ([`crate::calcular`]) nunca usa la holgura: sus totales
//! cuadran exacto.

use std::collections::BTreeSet;

use rust_decimal::Decimal;
use thiserror::Error;

use crate::calculo::base_imponible_linea;
use crate::catalogos::Tributo;
use crate::declarado::{DocumentoDeclarado, SubtotalDeclarado, TotalTributoDeclarado};
use crate::documento::Tarifa;
use crate::error::Ubicacion;

/// Holgura general de los valores monetarios (§5.2.1.1).
pub const HOLGURA: Decimal = Decimal::from_parts(200, 0, 0, false, 2);

/// Holgura del `TaxAmount` de IVA (§5.2.1.2).
pub const HOLGURA_IVA: Decimal = Decimal::from_parts(500, 0, 0, false, 2);

/// Regla del anexo (o propia, prefijo `FE-`) que se verificó.
///
/// Los códigos son los de la factura (`FA…`); en notas crédito y débito
/// aplican las reglas análogas (`CA…`, `DA…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Regla {
    /// `LineExtensionAmount` de línea = cantidad × precio − descuentos + cargos; 0 en muestras.
    Fav06,
    /// `TaxAmount` de línea = base × tarifa (o valor por unidad × cantidad).
    Fax07,
    /// Un `TaxTotal` de cabecera por cada tributo de línea; IVA e INC de cabecera deben estar en alguna línea.
    Fas01,
    /// `TaxTotal/TaxAmount` = Σ `TaxSubtotal/TaxAmount`.
    Fas02,
    /// `TaxSubtotal/TaxAmount` de cabecera = base × tarifa.
    Fas07,
    /// `LineExtensionAmount` = Σ líneas.
    Fau02,
    /// `TaxExclusiveAmount` = Σ bases imponibles de las líneas.
    Fau04,
    /// `TaxInclusiveAmount` = `LineExtensionAmount` + Σ `TaxTotal`.
    Fau06,
    /// `AllowanceTotalAmount` = Σ descuentos globales.
    Fau08,
    /// `ChargeTotalAmount` = Σ cargos globales.
    Fau10,
    /// `PayableAmount` = `TaxInclusive` − `AllowanceTotal` + `ChargeTotal` + `PayableRounding`.
    Fau14,
    /// Propia: cada subtotal de cabecera = Σ subtotales de línea del mismo tributo y tarifa.
    SubtotalesDeLinea,
    /// Propia: la estructura de totales no corresponde al cuerpo (líneas, impuestos).
    Estructura,
    /// Propia: monto negativo.
    MontoNegativo,
}

impl Regla {
    /// Código de la regla.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Fav06 => "FAV06",
            Self::Fax07 => "FAX07",
            Self::Fas01 => "FAS01",
            Self::Fas02 => "FAS02",
            Self::Fas07 => "FAS07",
            Self::Fau02 => "FAU02",
            Self::Fau04 => "FAU04",
            Self::Fau06 => "FAU06",
            Self::Fau08 => "FAU08",
            Self::Fau10 => "FAU10",
            Self::Fau14 => "FAU14",
            Self::SubtotalesDeLinea => "FE-SUBTOTALES",
            Self::Estructura => "FE-ESTRUCTURA",
            Self::MontoNegativo => "FE-NEGATIVO",
        }
    }
}

impl std::fmt::Display for Regla {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_code())
    }
}

/// Incumplimiento de una regla de totales.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{regla} ({ubicacion}{}): esperado {}, informado {informado} (holgura {holgura})",
    tributo.map(|t| format!(", tributo {}", t.as_code())).unwrap_or_default(),
    esperado.map_or_else(|| "(ausente)".to_owned(), |e| e.to_string()))]
pub struct ErrorRegla {
    /// Regla.
    pub regla: Regla,
    /// Dónde.
    pub ubicacion: Ubicacion,
    /// Tributo involucrado, si aplica.
    pub tributo: Option<Tributo>,
    /// Valor que exige la regla.
    /// `None` cuando la regla exige presencia (FAS01) o el cálculo desborda.
    pub esperado: Option<Decimal>,
    /// Valor declarado.
    pub informado: Decimal,
    /// Holgura aplicada.
    pub holgura: Decimal,
}

struct Revisor {
    errores: Vec<ErrorRegla>,
}

impl Revisor {
    fn comparar(
        &mut self,
        regla: Regla,
        ubicacion: Ubicacion,
        tributo: Option<Tributo>,
        esperado: Option<Decimal>,
        informado: Decimal,
        holgura: Decimal,
    ) {
        let fuera = esperado
            .and_then(|e| e.checked_sub(informado))
            .is_none_or(|d| d.abs() > holgura);
        if fuera {
            self.errores.push(ErrorRegla {
                regla,
                ubicacion,
                tributo,
                esperado,
                informado,
                holgura,
            });
        }
    }

    fn estructura(&mut self, ubicacion: Ubicacion, tributo: Option<Tributo>) {
        self.errores.push(ErrorRegla {
            regla: Regla::Estructura,
            ubicacion,
            tributo,
            esperado: None,
            informado: Decimal::ZERO,
            holgura: Decimal::ZERO,
        });
    }

    fn no_negativo(&mut self, ubicacion: Ubicacion, valor: Decimal) {
        if valor.is_sign_negative() && !valor.is_zero() {
            self.errores.push(ErrorRegla {
                regla: Regla::MontoNegativo,
                ubicacion,
                tributo: None,
                esperado: None,
                informado: valor,
                holgura: Decimal::ZERO,
            });
        }
    }
}

fn suma(valores: impl IntoIterator<Item = Decimal>) -> Option<Decimal> {
    valores
        .into_iter()
        .try_fold(Decimal::ZERO, |a, v| a.checked_add(v))
}

fn holgura_impuesto(t: Tributo) -> Decimal {
    if t == Tributo::Iva {
        HOLGURA_IVA
    } else {
        HOLGURA
    }
}

/// Valor que exige FAX07/FAS07 para un subtotal: `base × % / divisor`, o
/// `valor por unidad × unidades`.
fn valor_esperado(s: &SubtotalDeclarado, unidades: Decimal) -> Option<Decimal> {
    match s.tarifa {
        Tarifa::Porcentaje(p) => s
            .base
            .checked_mul(p)?
            .checked_div(Decimal::from(s.tributo.divisor_tarifa())),
        Tarifa::Nominal { valor_unitario } => valor_unitario.checked_mul(unidades),
    }
}

/// Verifica los totales declarados de `doc` con las holguras del anexo.
///
/// Para un documento propio: `validar_totales(&DocumentoDeclarado::from(&doc))`.
///
/// # Errors
/// Todas las reglas incumplidas, cada una con su código.
pub fn validar_totales(doc: &DocumentoDeclarado) -> Result<(), Vec<ErrorRegla>> {
    let mut r = Revisor {
        errores: Vec::new(),
    };
    let c = &doc.cuerpo;
    let t = &doc.totales;
    let ud = Ubicacion::Documento;

    if t.lineas.len() != c.lineas.len() || t.descuentos_cargos.len() != c.descuentos_cargos.len() {
        r.estructura(ud, None);
        return Err(r.errores);
    }

    let mut tributos_linea = BTreeSet::new();
    for (i, (l, tl)) in c.lineas.iter().zip(&t.lineas).enumerate() {
        let u = Ubicacion::Linea(i.saturating_add(1));
        if tl.descuentos_cargos.len() != l.descuentos_cargos.len()
            || tl.impuestos.len() != l.impuestos.len()
            || l.impuestos
                .iter()
                .zip(&tl.impuestos)
                .any(|(a, b)| a.tributo != b.tributo)
        {
            r.estructura(u, None);
            continue;
        }
        // FAV06.
        let esperado = if l.muestra_gratis.is_some() {
            Some(Decimal::ZERO)
        } else {
            let mut v = l.precio_unitario.checked_mul(l.cantidad);
            for (dc, valor) in l.descuentos_cargos.iter().zip(&tl.descuentos_cargos) {
                v = v.and_then(|v| {
                    if dc.es_cargo() {
                        v.checked_add(*valor)
                    } else {
                        v.checked_sub(*valor)
                    }
                });
            }
            v
        };
        let holgura = if l.muestra_gratis.is_some() {
            Decimal::ZERO
        } else {
            HOLGURA
        };
        r.comparar(Regla::Fav06, u, None, esperado, tl.valor, holgura);
        r.no_negativo(u, tl.valor);
        // FAX07.
        for s in &tl.impuestos {
            tributos_linea.insert(s.tributo);
            let unidades = if matches!(s.tarifa, Tarifa::Nominal { .. }) {
                l.cantidad
            } else {
                s.base
            };
            r.comparar(
                Regla::Fax07,
                u,
                Some(s.tributo),
                valor_esperado(s, unidades),
                s.valor,
                holgura_impuesto(s.tributo),
            );
            r.no_negativo(u, s.valor);
        }
    }

    // FAS01.
    let tributos_cabecera: BTreeSet<Tributo> = t.impuestos.iter().map(|x| x.tributo).collect();
    for tr in tributos_linea.difference(&tributos_cabecera) {
        r.comparar(
            Regla::Fas01,
            ud,
            Some(*tr),
            None,
            Decimal::ZERO,
            Decimal::ZERO,
        );
    }
    for tr in tributos_cabecera.difference(&tributos_linea) {
        if matches!(tr, Tributo::Iva | Tributo::Inc) {
            r.comparar(
                Regla::Fas01,
                ud,
                Some(*tr),
                None,
                Decimal::ZERO,
                Decimal::ZERO,
            );
        }
    }

    // FAS02, FAS07 y suma de subtotales de línea.
    for tt in &t.impuestos {
        revisar_cabecera(&mut r, tt, doc);
    }

    // FAU02 - FAU14.
    r.comparar(
        Regla::Fau02,
        ud,
        None,
        suma(t.lineas.iter().map(|l| l.valor)),
        t.valor_bruto,
        HOLGURA,
    );
    // FAU04 con el primer TaxTotal de cada línea, en el orden declarado.
    let bases = t
        .lineas
        .iter()
        .map(|l| base_imponible_linea(l.impuestos.first().map(|s| (s.tarifa, s.base))));
    r.comparar(
        Regla::Fau04,
        ud,
        None,
        suma(bases),
        t.base_imponible,
        HOLGURA,
    );
    let con_impuestos =
        suma(t.impuestos.iter().map(|x| x.valor)).and_then(|v| v.checked_add(t.valor_bruto));
    r.comparar(
        Regla::Fau06,
        ud,
        None,
        con_impuestos,
        t.total_con_impuestos,
        HOLGURA,
    );
    let globales = || c.descuentos_cargos.iter().zip(&t.descuentos_cargos);
    let descuentos = suma(globales().filter(|(dc, _)| !dc.es_cargo()).map(|(_, v)| *v));
    let cargos = suma(globales().filter(|(dc, _)| dc.es_cargo()).map(|(_, v)| *v));
    r.comparar(
        Regla::Fau08,
        ud,
        None,
        descuentos,
        t.total_descuentos,
        HOLGURA,
    );
    r.comparar(Regla::Fau10, ud, None, cargos, t.total_cargos, HOLGURA);
    let a_pagar = t
        .total_con_impuestos
        .checked_sub(t.total_descuentos)
        .and_then(|v| v.checked_add(t.total_cargos))
        .and_then(|v| v.checked_add(t.redondeo));
    r.comparar(Regla::Fau14, ud, None, a_pagar, t.total_a_pagar, HOLGURA);
    for v in [
        t.valor_bruto,
        t.base_imponible,
        t.total_con_impuestos,
        t.total_descuentos,
        t.total_cargos,
        t.total_anticipos,
        t.total_a_pagar,
    ] {
        r.no_negativo(ud, v);
    }

    if r.errores.is_empty() {
        Ok(())
    } else {
        Err(r.errores)
    }
}

fn revisar_cabecera(r: &mut Revisor, tt: &TotalTributoDeclarado, doc: &DocumentoDeclarado) {
    let ud = Ubicacion::Documento;
    let tr = Some(tt.tributo);
    r.comparar(
        Regla::Fas02,
        ud,
        tr,
        suma(tt.subtotales.iter().map(|s| s.valor)),
        tt.valor,
        // §5.2.1.2: también el TaxAmount de cabecera del IVA admite ±5.00.
        holgura_impuesto(tt.tributo),
    );
    for s in &tt.subtotales {
        if s.tributo != tt.tributo {
            r.estructura(ud, tr);
            continue;
        }
        r.comparar(
            Regla::Fas07,
            ud,
            tr,
            valor_esperado(s, s.base),
            s.valor,
            holgura_impuesto(s.tributo),
        );
        let de_lineas = suma(
            doc.totales
                .lineas
                .iter()
                .flat_map(|l| &l.impuestos)
                .filter(|x| x.tributo == s.tributo && x.tarifa == s.tarifa)
                .map(|x| x.valor),
        );
        r.comparar(
            Regla::SubtotalesDeLinea,
            ud,
            tr,
            de_lineas,
            s.valor,
            HOLGURA,
        );
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn holguras() {
        assert_eq!(HOLGURA.to_string(), "2.00");
        assert_eq!(HOLGURA_IVA.to_string(), "5.00");
    }

    #[test]
    fn codigos() {
        assert_eq!(Regla::Fau14.as_code(), "FAU14");
        assert_eq!(Regla::Fas01.to_string(), "FAS01");
    }
}
