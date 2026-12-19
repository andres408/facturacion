//! Cálculo de totales (anexo 1.9, reglas FAV06, FAX07, FAS02, FAU02-FAU14).
//!
//! Reglas de redondeo (ver también [`crate::redondeo`]):
//! 1. Aritmética `Decimal` exacta y con desbordamiento comprobado.
//! 2. Half-to-even a 2 decimales en: cada descuento/cargo, cada
//!    `LineExtensionAmount`, cada base gravable y cada `TaxAmount` de línea, y
//!    cada retención.
//! 3. Subtotales de cabecera, `TaxTotal` y `LegalMonetaryTotal` se **suman**
//!    con los valores ya redondeados: cuadran exacto, sin usar la holgura.

use std::collections::BTreeMap;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::catalogos::Tributo;
use crate::declarado::TotalesDeclarados;
use crate::documento::{Cuerpo, DescuentoCargo, Linea, Tarifa, ValorDescuentoCargo, monto};
use crate::error::{ErrorDominio, Ubicacion};
use crate::redondeo::redondear;

/// Getters de solo lectura (`#[must_use]`, por copia o referencia).
macro_rules! getters {
    ($tipo:ty { $($(#[$m:meta])* $campo:ident: copia $t:ty;)* } { $($(#[$m2:meta])* $campo2:ident: ref $t2:ty;)* }) => {
        impl $tipo {
            $(
                $(#[$m])*
                #[must_use]
                pub fn $campo(&self) -> $t {
                    self.$campo
                }
            )*
            $(
                $(#[$m2])*
                #[must_use]
                pub fn $campo2(&self) -> &$t2 {
                    &self.$campo2
                }
            )*
        }
    };
}

/// Un `TaxSubtotal` calculado: un par tributo + tarifa.
///
/// Solo lo produce [`calcular`]; para valores declarados de un XML ajeno ver
/// [`crate::SubtotalDeclarado`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Subtotal {
    tributo: Tributo,
    tarifa: Tarifa,
    base: Decimal,
    valor: Decimal,
}

getters!(Subtotal {
    /// Tributo.
    tributo: copia Tributo;
    /// Tarifa.
    tarifa: copia Tarifa;
    /// `cbc:TaxableAmount` en tarifas porcentuales; número de unidades
    /// gravadas (`cbc:BaseUnitMeasure`) en tarifas nominales.
    base: copia Decimal;
    /// `cbc:TaxAmount`.
    valor: copia Decimal;
} {});

/// Un `TaxTotal` (o `WithholdingTaxTotal`) calculado: un tributo con sus subtotales.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TotalTributo {
    tributo: Tributo,
    valor: Decimal,
    subtotales: Vec<Subtotal>,
}

getters!(TotalTributo {
    /// Tributo.
    tributo: copia Tributo;
    /// `cbc:TaxAmount` = Σ subtotales (FAS02).
    valor: copia Decimal;
} {
    /// Subtotales, uno por tarifa.
    subtotales: ref [Subtotal];
});

/// Valores calculados de una línea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TotalesLinea {
    valor: Decimal,
    descuentos_cargos: Vec<Decimal>,
    bases_descuentos_cargos: Vec<Decimal>,
    impuestos: Vec<Subtotal>,
    base_imponible: Decimal,
}

getters!(TotalesLinea {
    /// `cbc:LineExtensionAmount` (FAV06).
    valor: copia Decimal;
    /// Aporte de la línea a `TaxExclusiveAmount` (FAU04): la base del primer
    /// impuesto si es porcentual; 0 si es nominal o la línea es excluida.
    base_imponible: copia Decimal;
} {
    /// `Amount` de cada descuento/cargo, alineado con `Linea::descuentos_cargos`.
    descuentos_cargos: ref [Decimal];
    /// `BaseAmount` usada en cada descuento/cargo (la informada o, si falta,
    /// precio × cantidad sin redondear), alineada con `Linea::descuentos_cargos`.
    bases_descuentos_cargos: ref [Decimal];
    /// Un subtotal por impuesto, alineado con `Linea::impuestos` (FAX07).
    /// [`calcular`] los deja en orden canónico: porcentuales de mayor a menor
    /// base y luego nominales.
    impuestos: ref [Subtotal];
});

/// Totales calculados del documento (`LegalMonetaryTotal` o, en la nota
/// débito, `RequestedMonetaryTotal`, con los mismos campos).
///
/// Campos privados: solo los produce [`calcular`] y no se pueden alterar.
/// Para valores declarados ver [`crate::TotalesDeclarados`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Totales {
    lineas: Vec<TotalesLinea>,
    descuentos_cargos: Vec<Decimal>,
    bases_descuentos_cargos: Vec<Decimal>,
    impuestos: Vec<TotalTributo>,
    retenciones: Vec<TotalTributo>,
    valor_bruto: Decimal,
    base_imponible: Decimal,
    total_con_impuestos: Decimal,
    total_descuentos: Decimal,
    total_cargos: Decimal,
    total_anticipos: Decimal,
    redondeo: Decimal,
    total_a_pagar: Decimal,
}

getters!(Totales {
    /// `LineExtensionAmount` = Σ líneas (FAU02).
    valor_bruto: copia Decimal;
    /// `TaxExclusiveAmount` = Σ bases imponibles de las líneas (FAU04).
    base_imponible: copia Decimal;
    /// `TaxInclusiveAmount` = valor bruto + Σ `TaxTotal` (FAU06).
    total_con_impuestos: copia Decimal;
    /// `AllowanceTotalAmount` = Σ descuentos globales (FAU08).
    total_descuentos: copia Decimal;
    /// `ChargeTotalAmount` = Σ cargos globales (FAU10).
    total_cargos: copia Decimal;
    /// `PrepaidAmount` = Σ anticipos (informativo).
    total_anticipos: copia Decimal;
    /// `PayableRoundingAmount`.
    redondeo: copia Decimal;
    /// `PayableAmount` = con impuestos − descuentos + cargos + redondeo (FAU14).
    total_a_pagar: copia Decimal;
} {
    /// Por línea, alineado con `Cuerpo::lineas`.
    lineas: ref [TotalesLinea];
    /// `Amount` de cada descuento/cargo global, alineado con `Cuerpo::descuentos_cargos`.
    descuentos_cargos: ref [Decimal];
    /// `BaseAmount` usada en cada descuento/cargo global (la informada o, si
    /// falta, `LineExtensionAmount`), alineada con `Cuerpo::descuentos_cargos`.
    bases_descuentos_cargos: ref [Decimal];
    /// `TaxTotal` de cabecera, uno por tributo, en orden de código.
    impuestos: ref [TotalTributo];
    /// `WithholdingTaxTotal`, uno por tributo (no afectan los totales).
    retenciones: ref [TotalTributo];
});

/// Cuerpo de un documento junto con sus totales **calculados**.
///
/// Campos privados: solo se obtiene con [`calcular`] (o al deserializar, que
/// recalcula), así que los totales siempre corresponden al cuerpo. Para
/// revisar los valores declarados de un XML ajeno se usa
/// [`crate::DocumentoDeclarado`] con [`crate::validar_totales`].
///
/// Al deserializar se **recalcula** con [`calcular`]: si el JSON trae
/// `totales`, deben coincidir exactamente con los recalculados (si no,
/// [`ErrorDominio::TotalesNoCoinciden`]); si no los trae, se calculan.
///
/// Desde fuera del crate no se puede armar ni alterar:
///
/// ```compile_fail
/// # fn f(cuerpo: fe_domain::Cuerpo, totales: fe_domain::Totales) {
/// let _ = fe_domain::Documento { cuerpo, totales };
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(mut doc: fe_domain::Documento) {
/// doc.totales.total_a_pagar = rust_decimal::Decimal::ZERO;
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(doc: &mut fe_domain::Documento) {
/// doc.totales().total_a_pagar = rust_decimal::Decimal::ZERO;
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DocumentoSinValidar")]
pub struct Documento {
    cuerpo: Cuerpo,
    totales: Totales,
}

getters!(Documento {} {
    /// Entrada, con los impuestos de cada línea en orden canónico.
    cuerpo: ref Cuerpo;
    /// Totales calculados.
    totales: ref Totales;
});

impl Documento {
    /// Devuelve el cuerpo (los totales se descartan).
    #[must_use]
    pub fn into_cuerpo(self) -> Cuerpo {
        self.cuerpo
    }
}

/// Forma serializada de [`Documento`] antes de recalcular.
#[derive(Deserialize)]
struct DocumentoSinValidar {
    cuerpo: Cuerpo,
    #[serde(default)]
    totales: Option<TotalesDeclarados>,
}

impl TryFrom<DocumentoSinValidar> for Documento {
    type Error = ErrorDominio;
    fn try_from(v: DocumentoSinValidar) -> Result<Self, Self::Error> {
        let doc = calcular(v.cuerpo)?;
        match v.totales {
            Some(t) if t != TotalesDeclarados::from(&doc.totales) => {
                Err(ErrorDominio::TotalesNoCoinciden)
            }
            _ => Ok(doc),
        }
    }
}

/// Valida el cuerpo y calcula todos sus totales.
///
/// # Errors
/// Cualquier [`ErrorDominio`] de validación, de desbordamiento o de montos
/// resultantes negativos.
pub fn calcular(mut cuerpo: Cuerpo) -> Result<Documento, ErrorDominio> {
    cuerpo.validar()?;
    let doc = Ubicacion::Documento;

    let mut lineas = Vec::with_capacity(cuerpo.lineas.len());
    for (i, l) in cuerpo.lineas.iter_mut().enumerate() {
        lineas.push(calcular_linea(l, Ubicacion::Linea(i.saturating_add(1)))?);
    }
    let valor_bruto = sumar(lineas.iter().map(|l| l.valor), doc, "LineExtensionAmount")?;
    let base_imponible = sumar(
        lineas.iter().map(|l| l.base_imponible),
        doc,
        "TaxExclusiveAmount",
    )?;

    let impuestos = agrupar(lineas.iter().flat_map(|l| l.impuestos.iter().cloned()), doc)?;
    let total_impuestos = sumar(impuestos.iter().map(|t| t.valor), doc, "TaxTotal/TaxAmount")?;
    let total_con_impuestos = sumar([valor_bruto, total_impuestos], doc, "TaxInclusiveAmount")?;

    let (descuentos_cargos, bases_descuentos_cargos, total_descuentos, total_cargos) =
        aplicar_descuentos_cargos(&cuerpo.descuentos_cargos, valor_bruto, doc)?;

    let mut retenciones_sub = Vec::with_capacity(cuerpo.retenciones.len());
    for r in &cuerpo.retenciones {
        let base = redondear(r.base);
        let valor = porcentaje_de(
            base,
            r.porcentaje,
            r.tributo.divisor_tarifa(),
            doc,
            "WithholdingTaxTotal",
        )?;
        retenciones_sub.push(Subtotal {
            tributo: r.tributo,
            tarifa: Tarifa::Porcentaje(r.porcentaje),
            base,
            valor,
        });
    }
    let retenciones = agrupar(retenciones_sub.into_iter(), doc)?;

    let total_anticipos = sumar(
        cuerpo.anticipos.iter().map(|a| redondear(a.valor)),
        doc,
        "PrepaidAmount",
    )?;
    let redondeo = redondear(cuerpo.redondeo);
    let total_a_pagar = total_con_impuestos
        .checked_sub(total_descuentos)
        .and_then(|v| v.checked_add(total_cargos))
        .and_then(|v| v.checked_add(redondeo))
        .ok_or(ErrorDominio::Desbordamiento {
            ubicacion: doc,
            campo: "PayableAmount",
        })?;
    monto(total_a_pagar, doc, "PayableAmount")?;
    for (campo, v) in [
        ("LineExtensionAmount", valor_bruto),
        ("TaxExclusiveAmount", base_imponible),
        ("TaxInclusiveAmount", total_con_impuestos),
        ("AllowanceTotalAmount", total_descuentos),
        ("ChargeTotalAmount", total_cargos),
        ("PrepaidAmount", total_anticipos),
    ] {
        monto(v, doc, campo)?;
    }

    let totales = Totales {
        lineas,
        descuentos_cargos,
        bases_descuentos_cargos,
        impuestos,
        retenciones,
        valor_bruto,
        base_imponible,
        total_con_impuestos,
        total_descuentos,
        total_cargos,
        total_anticipos,
        redondeo,
        total_a_pagar,
    };
    Ok(Documento { cuerpo, totales })
}

/// Calcula una línea y deja `l.impuestos` en el orden canónico (ver
/// [`orden_canonico`]).
fn calcular_linea(l: &mut Linea, u: Ubicacion) -> Result<TotalesLinea, ErrorDominio> {
    // FAV06: cantidad × precio unitario − descuentos + cargos.
    let bruto = l
        .precio_unitario
        .checked_mul(l.cantidad)
        .ok_or(ErrorDominio::Desbordamiento {
            ubicacion: u,
            campo: "LineExtensionAmount",
        })?;
    let (descuentos_cargos, bases_descuentos_cargos, descuentos, cargos) =
        aplicar_descuentos_cargos(&l.descuentos_cargos, bruto, u)?;
    let valor = if l.muestra_gratis.is_some() {
        redondear(Decimal::ZERO)
    } else {
        let v = bruto
            .checked_sub(descuentos)
            .and_then(|v| v.checked_add(cargos))
            .ok_or(ErrorDominio::Desbordamiento {
                ubicacion: u,
                campo: "LineExtensionAmount",
            })?;
        redondear(v)
    };
    monto(valor, u, "LineExtensionAmount")?;

    let base_por_defecto = l
        .muestra_gratis
        .as_ref()
        .map_or(valor, |m| redondear(m.valor));
    let mut pares = Vec::with_capacity(l.impuestos.len());
    for imp in &l.impuestos {
        let sub = match imp.tarifa {
            Tarifa::Porcentaje(p) => {
                let base = redondear(imp.base_gravable.unwrap_or(base_por_defecto));
                let valor = porcentaje_de(base, p, imp.tributo.divisor_tarifa(), u, "TaxAmount")?;
                Subtotal {
                    tributo: imp.tributo,
                    tarifa: imp.tarifa,
                    base,
                    valor,
                }
            }
            Tarifa::Nominal { valor_unitario } => {
                let valor = valor_unitario
                    .checked_mul(l.cantidad)
                    .map(redondear)
                    .ok_or(ErrorDominio::Desbordamiento {
                        ubicacion: u,
                        campo: "TaxAmount",
                    })?;
                Subtotal {
                    tributo: imp.tributo,
                    tarifa: imp.tarifa,
                    base: l.cantidad,
                    valor,
                }
            }
        };
        monto(sub.valor, u, "TaxAmount")?;
        pares.push((imp.clone(), sub));
    }
    pares.sort_by(|a, b| orden_canonico(&a.1, &b.1));
    let (entrada, impuestos): (Vec<_>, Vec<_>) = pares.into_iter().unzip();
    l.impuestos = entrada;
    let base_imponible = base_imponible_linea(impuestos.first().map(|s| (s.tarifa, s.base)));
    Ok(TotalesLinea {
        valor,
        descuentos_cargos,
        bases_descuentos_cargos,
        impuestos,
        base_imponible,
    })
}

/// Orden canónico de los impuestos de una línea: primero los porcentuales, de
/// mayor a menor base (desempate por código de tributo), y al final los
/// nominales (por código de tributo). El generador UBL (Fase 2) debe emitir
/// los `TaxTotal` de línea en este orden, porque FAU04 toma el primero.
pub(crate) fn orden_canonico(a: &Subtotal, b: &Subtotal) -> std::cmp::Ordering {
    let nominal = |s: &Subtotal| matches!(s.tarifa, Tarifa::Nominal { .. });
    nominal(a)
        .cmp(&nominal(b))
        .then_with(|| {
            if nominal(a) {
                std::cmp::Ordering::Equal
            } else {
                b.base.cmp(&a.base)
            }
        })
        .then_with(|| a.tributo.cmp(&b.tributo))
}

/// Aporte de una línea a `TaxExclusiveAmount` (FAU04, XPath de la pág. 85:
/// `InvoiceLine/cac:TaxTotal[1]/cac:TaxSubtotal/cbc:TaxableAmount`): la base
/// del **primer** impuesto si es porcentual; 0 si es nominal o no hay.
///
/// Recibe la tarifa y la base del primer impuesto; la usan tanto [`calcular`]
/// como [`crate::validar_totales`].
pub(crate) fn base_imponible_linea(primero: Option<(Tarifa, Decimal)>) -> Decimal {
    match primero {
        Some((Tarifa::Porcentaje(_), base)) => base,
        _ => redondear(Decimal::ZERO),
    }
}

/// Calcula cada descuento/cargo sobre `base_natural` y devuelve
/// (valores, bases usadas, Σ descuentos, Σ cargos).
fn aplicar_descuentos_cargos(
    lista: &[DescuentoCargo],
    base_natural: Decimal,
    u: Ubicacion,
) -> Result<(Vec<Decimal>, Vec<Decimal>, Decimal, Decimal), ErrorDominio> {
    let mut valores = Vec::with_capacity(lista.len());
    let mut bases = Vec::with_capacity(lista.len());
    let mut descuentos = Decimal::ZERO;
    let mut cargos = Decimal::ZERO;
    for dc in lista {
        let base = dc.base_informada().unwrap_or(base_natural);
        let valor = match dc.valor {
            ValorDescuentoCargo::Porcentaje { porcentaje, .. } => {
                porcentaje_de(base, porcentaje, 100, u, "AllowanceCharge/Amount")?
            }
            ValorDescuentoCargo::Fijo { valor, .. } => redondear(valor),
        };
        let acumulado = if dc.es_cargo() {
            &mut cargos
        } else {
            &mut descuentos
        };
        // Se compara con la base redondeada: un 100 % de 10.005 da 10.00 o
        // 10.01 (half-even) y no debe rechazarse por el redondeo.
        if !dc.es_cargo() && valor > redondear(base) {
            return Err(ErrorDominio::DescuentoMayorQueBase {
                ubicacion: u,
                valor,
                base,
            });
        }
        *acumulado = acumulado
            .checked_add(valor)
            .ok_or(ErrorDominio::Desbordamiento {
                ubicacion: u,
                campo: "AllowanceCharge/Amount",
            })?;
        valores.push(valor);
        bases.push(base);
    }
    Ok((valores, bases, redondear(descuentos), redondear(cargos)))
}

/// `redondear(base × porcentaje / divisor)`.
fn porcentaje_de(
    base: Decimal,
    porcentaje: Decimal,
    divisor: u32,
    u: Ubicacion,
    campo: &'static str,
) -> Result<Decimal, ErrorDominio> {
    base.checked_mul(porcentaje)
        .and_then(|v| v.checked_div(Decimal::from(divisor)))
        .map(redondear)
        .ok_or(ErrorDominio::Desbordamiento {
            ubicacion: u,
            campo,
        })
}

fn sumar(
    valores: impl IntoIterator<Item = Decimal>,
    u: Ubicacion,
    campo: &'static str,
) -> Result<Decimal, ErrorDominio> {
    valores
        .into_iter()
        .try_fold(Decimal::ZERO, |acc, v| acc.checked_add(v))
        // Los sumandos ya tienen 2 decimales: `redondear` solo fija la escala.
        .map(redondear)
        .ok_or(ErrorDominio::Desbordamiento {
            ubicacion: u,
            campo,
        })
}

/// Agrupa subtotales por tributo y tarifa, sumando bases y valores (ya
/// redondeados). El orden es por código de tributo y luego por tarifa.
pub(crate) fn agrupar(
    subtotales: impl Iterator<Item = Subtotal>,
    u: Ubicacion,
) -> Result<Vec<TotalTributo>, ErrorDominio> {
    let mut mapa: BTreeMap<Tributo, BTreeMap<Tarifa, Subtotal>> = BTreeMap::new();
    let desborde = ErrorDominio::Desbordamiento {
        ubicacion: u,
        campo: "TaxSubtotal",
    };
    for s in subtotales {
        let por_tarifa = mapa.entry(s.tributo).or_default();
        match por_tarifa.get_mut(&s.tarifa) {
            Some(acc) => {
                acc.base = acc
                    .base
                    .checked_add(s.base)
                    .ok_or_else(|| desborde.clone())?;
                acc.valor = acc
                    .valor
                    .checked_add(s.valor)
                    .ok_or_else(|| desborde.clone())?;
            }
            None => {
                por_tarifa.insert(s.tarifa, s);
            }
        }
    }
    let mut salida = Vec::with_capacity(mapa.len());
    for (tributo, por_tarifa) in mapa {
        let subtotales: Vec<Subtotal> = por_tarifa.into_values().collect();
        let valor = sumar(subtotales.iter().map(|s| s.valor), u, "TaxTotal/TaxAmount")?;
        salida.push(TotalTributo {
            tributo,
            valor,
            subtotales,
        });
    }
    Ok(salida)
}
