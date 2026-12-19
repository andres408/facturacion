//! Vectores oficiales: recalcula con `fe-domain` los XML de ejemplo de la
//! Caja de herramientas DIAN v1.9 (`docs/dian/caja/Ejemplificaciones/XMLs de
//! ejemplo/`) y compara **exacto** con los totales declarados.
//!
//! Para cada ejemplo:
//! 1. Se extraen las líneas (cantidad, precio, descuentos y cargos,
//!    impuestos), los descuentos/cargos globales, retenciones y anticipos.
//! 2. Se reconstruye el [`Cuerpo`] del dominio y se calcula con [`calcular`].
//! 3. Se compara con `LineExtensionAmount`, `TaxExclusiveAmount`,
//!    `TaxInclusiveAmount`, `AllowanceTotalAmount`, `ChargeTotalAmount`,
//!    `PayableAmount`, `PrepaidAmount`, los `TaxTotal` de cabecera, el valor
//!    y los impuestos de cada línea y las retenciones de cabecera.
//! 4. Además se arma un `DocumentoDeclarado` con los valores **declarados** y se
//!    revisa con [`validar_totales`]; se fija qué reglas incumple cada ejemplo.
//!
//! Decisiones de lectura (documentadas en el informe de la Fase 1):
//! - La base gravable (`TaxableAmount`) se toma del XML solo cuando difiere de
//!   la base por defecto (FAX05: la fija el emisor).
//! - Los descuentos y cargos se leen como valor fijo (`Amount`): en varios
//!   ejemplos `MultiplierFactorNumeric` no corresponde al valor.
//! - Los `TaxTotal` de cabecera con valor y base 0 de un tributo que ninguna
//!   línea trae (ICA/INC "informativos") no se comparan con el cálculo, pero sí
//!   se pasan a `validar_totales` (FAS01b los rechaza para INC).
//! - `BaseQuantity` se ignora (ver FAV06 en la documentación del crate).
//!
//! Fase 2: en los que se reproducen exacto, además se genera el XML con
//! `fe-ubl` (en COP, con emisor y adquirente sintéticos), se lee de vuelta y
//! se comparan sus totales con los **declarados** en el XML oficial; y el
//! `cbc:UUID` generado se recalcula con `fe_ubl::verificar_cufe`.

mod comun;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use comun::Nodo;
use fe_domain::catalogos::{CodigoDescuentoCargo, TipoPrecioReferencia, Tributo, UnidadMedida};
use fe_domain::{
    Anticipo, ClaseDescuentoCargo, Cuerpo, DescuentoCargo, DocumentoDeclarado, Impuesto, Linea,
    MuestraGratis, Retencion, SubtotalDeclarado as Subtotal, Tarifa,
    TotalTributoDeclarado as TotalTributo, TotalesDeclarados as Totales,
    TotalesLineaDeclarados as TotalesLinea, ValorDescuentoCargo, calcular, validar_totales,
};
use rust_decimal::Decimal;

fn carpeta() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/dian/caja/Ejemplificaciones/XMLs de ejemplo")
}

fn dec(s: &str) -> Result<Decimal, String> {
    Decimal::from_str(s.trim()).map_err(|e| format!("decimal '{s}': {e}"))
}

fn dec_en(n: &Nodo, ruta: &[&str]) -> Result<Option<Decimal>, String> {
    n.texto_en(ruta).map(dec).transpose()
}

fn cero() -> Decimal {
    Decimal::ZERO
}

/// Resultado de procesar un ejemplo.
#[derive(Debug, Default)]
struct Informe {
    /// Error al leer o calcular (por ejemplo tributo no soportado).
    error: Option<String>,
    /// Diferencias entre lo calculado y lo declarado.
    diferencias: Vec<String>,
    /// Reglas que incumplen los valores declarados según `validar_totales`.
    reglas: Vec<&'static str>,
    /// Decisiones de lectura tomadas para este ejemplo.
    notas: Vec<String>,
    /// Valores declarados y calculados (para reportes).
    declarado: Option<Totales>,
    calculado: Option<Totales>,
    /// Documento calculado y datos del XML oficial para generar el UBL.
    documento: Option<fe_domain::Documento>,
    raiz: String,
    customization: String,
}

struct Leido {
    cuerpo: Cuerpo,
    declarado: Totales,
    notas: Vec<String>,
}

fn descuento_cargo(
    ac: &Nodo,
    notas: &mut Vec<String>,
    donde: &str,
) -> Result<(DescuentoCargo, Decimal), String> {
    let es_cargo = ac
        .texto_en(&["ChargeIndicator"])
        .ok_or("sin ChargeIndicator")?
        == "true";
    let valor = dec_en(ac, &["Amount"])?.ok_or("sin Amount")?;
    let base = dec_en(ac, &["BaseAmount"])?;
    let codigo = match ac.texto_en(&["AllowanceChargeReasonCode"]) {
        None => None,
        Some(c) => match CodigoDescuentoCargo::try_from(c) {
            Ok(v) if v.es_cargo() == es_cargo => Some(v),
            _ => {
                notas.push(format!("{donde}: código de descuento/cargo '{c}' fuera de §13.3.8 o de otra clase; se ignora"));
                None
            }
        },
    };
    let dc = DescuentoCargo {
        clase: if es_cargo {
            ClaseDescuentoCargo::Cargo
        } else {
            ClaseDescuentoCargo::Descuento
        },
        codigo,
        motivo: None,
        valor: ValorDescuentoCargo::Fijo { valor, base },
    };
    Ok((dc, valor))
}

fn tributo_de(st: &Nodo) -> Result<Tributo, String> {
    let id = st
        .texto_en(&["TaxCategory", "TaxScheme", "ID"])
        .ok_or("subtotal sin tributo")?;
    Tributo::try_from(id).map_err(|e| e.to_string())
}

/// Subtotal declarado; `unidades` se usa como base de los nominales sin `TaxableAmount`.
fn subtotal_declarado(st: &Nodo, unidades: Decimal) -> Result<Subtotal, String> {
    let tributo = tributo_de(st)?;
    let valor = dec_en(st, &["TaxAmount"])?.ok_or("subtotal sin TaxAmount")?;
    let tarifa = match (
        dec_en(st, &["TaxCategory", "Percent"])?,
        dec_en(st, &["PerUnitAmount"])?,
    ) {
        (Some(p), _) => Tarifa::Porcentaje(p),
        (None, Some(v)) => Tarifa::Nominal { valor_unitario: v },
        (None, None) => return Err("subtotal sin Percent ni PerUnitAmount".into()),
    };
    let base = match tarifa {
        Tarifa::Porcentaje(_) => dec_en(st, &["TaxableAmount"])?.unwrap_or_default(),
        Tarifa::Nominal { .. } => dec_en(st, &["TaxableAmount"])?.unwrap_or(unidades),
    };
    Ok(Subtotal {
        tributo,
        tarifa,
        base,
        valor,
    })
}

fn total_tributo(
    tt: &Nodo,
    unidades_por_tributo: impl Fn(Tributo) -> Decimal,
) -> Result<TotalTributo, String> {
    let mut subtotales = Vec::new();
    for st in tt.todos("TaxSubtotal") {
        let t = tributo_de(st)?;
        subtotales.push(subtotal_declarado(st, unidades_por_tributo(t))?);
    }
    let tributo = subtotales
        .first()
        .map(|s| s.tributo)
        .ok_or("TaxTotal sin subtotales")?;
    let valor = dec_en(tt, &["TaxAmount"])?.ok_or("TaxTotal sin TaxAmount")?;
    Ok(TotalTributo {
        tributo,
        valor,
        subtotales,
    })
}

fn leer_ejemplo(raiz: &Nodo) -> Result<Leido, String> {
    let mut notas = Vec::new();
    let (etiqueta, cantidad_tag) = match raiz.nombre.as_str() {
        "Invoice" => ("InvoiceLine", "InvoicedQuantity"),
        "CreditNote" => ("CreditNoteLine", "CreditedQuantity"),
        "DebitNote" => ("DebitNoteLine", "DebitedQuantity"),
        otro => return Err(format!("raíz desconocida {otro}")),
    };

    let mut lineas = Vec::new();
    let mut lineas_decl = Vec::new();
    for (i, ln) in raiz.todos(etiqueta).enumerate() {
        let donde = format!("línea {}", i + 1);
        let q = ln.ruta(&[cantidad_tag]).ok_or("línea sin cantidad")?;
        let cantidad = dec(&q.texto)?;
        let unidad = UnidadMedida::try_from(q.atributo("unitCode").unwrap_or(""))
            .map_err(|e| e.to_string())?;
        let precio = dec_en(ln, &["Price", "PriceAmount"])?.ok_or("línea sin PriceAmount")?;
        let lea = dec_en(ln, &["LineExtensionAmount"])?.ok_or("línea sin LineExtensionAmount")?;
        if let Some(bq) = dec_en(ln, &["Price", "BaseQuantity"])?
            && bq != cantidad
        {
            notas.push(format!(
                "{donde}: BaseQuantity {bq} != cantidad {cantidad} (se ignora)"
            ));
        }
        let muestra = match ln.ruta(&["PricingReference", "AlternativeConditionPrice"]) {
            None => None,
            Some(acp) => Some(MuestraGratis {
                tipo: TipoPrecioReferencia::try_from(
                    acp.texto_en(&["PriceTypeCode"]).unwrap_or(""),
                )
                .map_err(|e| e.to_string())?,
                valor: dec_en(acp, &["PriceAmount"])?.ok_or("PricingReference sin PriceAmount")?,
            }),
        };
        let mut dcs = Vec::new();
        let mut dcs_decl = Vec::new();
        for ac in ln.todos("AllowanceCharge") {
            let (dc, v) = descuento_cargo(ac, &mut notas, &donde)?;
            dcs.push(dc);
            dcs_decl.push(v);
        }
        let base_defecto = muestra.as_ref().map_or(lea, |m| m.valor);
        let mut impuestos = Vec::new();
        let mut subs_decl = Vec::new();
        for tt in ln.todos("TaxTotal") {
            for st in tt.todos("TaxSubtotal") {
                let s = subtotal_declarado(st, cantidad)?;
                let base_gravable = match s.tarifa {
                    Tarifa::Porcentaje(_) if s.base != base_defecto => {
                        notas.push(format!(
                            "{donde}: base gravable {} del tributo {} distinta de la base por defecto {base_defecto}; se toma la del XML (FAX05)",
                            s.base, s.tributo
                        ));
                        Some(s.base)
                    }
                    _ => None,
                };
                if let Tarifa::Nominal { .. } = s.tarifa
                    && let Some(bum) = dec_en(st, &["BaseUnitMeasure"])?
                    && bum != cantidad
                {
                    notas.push(format!(
                        "{donde}: BaseUnitMeasure {bum} != cantidad {cantidad} en nominal {}",
                        s.tributo
                    ));
                }
                impuestos.push(Impuesto {
                    tributo: s.tributo,
                    tarifa: s.tarifa,
                    base_gravable,
                });
                subs_decl.push(s);
            }
        }
        if ln.todos("WithholdingTaxTotal").next().is_some() {
            notas.push(format!(
                "{donde}: WithholdingTaxTotal de línea no se modela (solo cabecera)"
            ));
        }
        // FAU04 (XPath pág. 85): base del primer TaxTotal de la línea, si es porcentual.
        let base_imponible = match subs_decl.first() {
            Some(s) if matches!(s.tarifa, Tarifa::Porcentaje(_)) => s.base,
            _ => Decimal::ZERO,
        };
        lineas.push(Linea {
            descripcion: ln
                .texto_en(&["Item", "Description"])
                .unwrap_or("")
                .to_owned(),
            cantidad,
            unidad,
            precio_unitario: precio,
            descuentos_cargos: dcs,
            impuestos,
            muestra_gratis: muestra,
        });
        lineas_decl.push(TotalesLinea {
            valor: lea,
            descuentos_cargos: dcs_decl,
            impuestos: subs_decl,
            base_imponible,
        });
    }

    let mut globales = Vec::new();
    let mut globales_decl = Vec::new();
    for ac in raiz.todos("AllowanceCharge") {
        let (dc, v) = descuento_cargo(ac, &mut notas, "global")?;
        globales.push(dc);
        globales_decl.push(v);
    }

    let mut retenciones = Vec::new();
    let mut retenciones_decl = Vec::new();
    for wt in raiz.todos("WithholdingTaxTotal") {
        for st in wt.todos("TaxSubtotal") {
            let s = subtotal_declarado(st, cero())?;
            if let Tarifa::Porcentaje(p) = s.tarifa {
                retenciones.push(Retencion {
                    tributo: s.tributo,
                    porcentaje: p,
                    base: s.base,
                });
            }
        }
        retenciones_decl.push(total_tributo(wt, |_| cero())?);
    }

    let mut anticipos = Vec::new();
    for pp in raiz.todos("PrepaidPayment") {
        anticipos.push(Anticipo {
            valor: dec_en(pp, &["PaidAmount"])?.ok_or("PrepaidPayment sin PaidAmount")?,
            fecha: None,
        });
    }

    // Unidades por tributo nominal, para los subtotales de cabecera sin TaxableAmount.
    let unidades = |t: Tributo| -> Decimal {
        lineas
            .iter()
            .filter(|l| l.impuestos.iter().any(|i| i.tributo == t))
            .map(|l| l.cantidad)
            .sum()
    };
    let mut impuestos_decl = Vec::new();
    for tt in raiz.todos("TaxTotal") {
        impuestos_decl.push(total_tributo(tt, unidades)?);
    }

    let lmt = raiz
        .ruta(&["LegalMonetaryTotal"])
        .or_else(|| raiz.ruta(&["RequestedMonetaryTotal"]))
        .ok_or("sin LegalMonetaryTotal ni RequestedMonetaryTotal")?;
    let campo = |n: &str| dec_en(lmt, &[n]).map(Option::unwrap_or_default);
    let redondeo = campo("PayableRoundingAmount")?;
    let declarado = Totales {
        lineas: lineas_decl,
        descuentos_cargos: globales_decl,
        impuestos: impuestos_decl,
        retenciones: retenciones_decl,
        valor_bruto: campo("LineExtensionAmount")?,
        base_imponible: campo("TaxExclusiveAmount")?,
        total_con_impuestos: campo("TaxInclusiveAmount")?,
        total_descuentos: campo("AllowanceTotalAmount")?,
        total_cargos: campo("ChargeTotalAmount")?,
        total_anticipos: campo("PrepaidAmount")?,
        redondeo,
        total_a_pagar: campo("PayableAmount")?,
    };
    let cuerpo = Cuerpo {
        lineas,
        descuentos_cargos: globales,
        retenciones,
        anticipos,
        redondeo,
    };
    Ok(Leido {
        cuerpo,
        declarado,
        notas,
    })
}

fn comparar(nombre: &str, calc: Decimal, decl: Decimal, dif: &mut Vec<String>) {
    if calc != decl {
        dif.push(format!("{nombre}: calculado {calc}, XML {decl}"));
    }
}

/// Subtotales comparables: (tarifa, base si es porcentual, valor), ordenados.
fn clave(subs: &[Subtotal]) -> Vec<(Tarifa, Option<Decimal>, Decimal)> {
    let mut v: Vec<_> = subs
        .iter()
        .map(|s| {
            let base = matches!(s.tarifa, Tarifa::Porcentaje(_)).then_some(s.base.normalize());
            let tarifa = match s.tarifa {
                Tarifa::Porcentaje(p) => Tarifa::Porcentaje(p.normalize()),
                Tarifa::Nominal { valor_unitario } => Tarifa::Nominal {
                    valor_unitario: valor_unitario.normalize(),
                },
            };
            (tarifa, base, s.valor.normalize())
        })
        .collect();
    v.sort();
    v
}

fn comparar_tributos(
    prefijo: &str,
    calc: &[TotalTributo],
    decl: &[TotalTributo],
    dif: &mut Vec<String>,
) {
    let tributos: BTreeSet<Tributo> = calc.iter().chain(decl).map(|t| t.tributo).collect();
    for t in tributos {
        let c = calc.iter().find(|x| x.tributo == t);
        let d = decl.iter().find(|x| x.tributo == t);
        match (c, d) {
            (Some(c), Some(d)) => {
                comparar(&format!("{prefijo} {t} TaxAmount"), c.valor, d.valor, dif);
                if clave(&c.subtotales) != clave(&d.subtotales) {
                    dif.push(format!(
                        "{prefijo} {t} subtotales: calculado {:?}, XML {:?}",
                        clave(&c.subtotales),
                        clave(&d.subtotales)
                    ));
                }
            }
            (Some(c), None) => dif.push(format!(
                "{prefijo} {t}: calculado {}, ausente en el XML",
                c.valor
            )),
            (None, Some(d)) => dif.push(format!(
                "{prefijo} {t}: ausente en el cálculo, XML {}",
                d.valor
            )),
            (None, None) => {}
        }
    }
}

fn informe(archivo: &str) -> Informe {
    let mut inf = Informe::default();
    let texto = match std::fs::read_to_string(carpeta().join(archivo)) {
        Ok(t) => t,
        Err(e) => {
            inf.error = Some(format!("no se pudo leer {archivo}: {e}"));
            return inf;
        }
    };
    let raiz = match comun::leer(&texto) {
        Ok(r) => r,
        Err(e) => {
            inf.error = Some(e);
            return inf;
        }
    };
    let leido = match leer_ejemplo(&raiz) {
        Ok(l) => l,
        Err(e) => {
            inf.error = Some(e);
            return inf;
        }
    };
    inf.notas = leido.notas;
    inf.raiz = raiz.nombre.clone();
    inf.customization = raiz
        .texto_en(&["CustomizationID"])
        .unwrap_or_default()
        .trim()
        .to_owned();

    // Validación de los valores declarados.
    let declarado = DocumentoDeclarado {
        cuerpo: leido.cuerpo.clone(),
        totales: leido.declarado.clone(),
    };
    if let Err(errores) = validar_totales(&declarado) {
        let mut r: Vec<&'static str> = errores.iter().map(|e| e.regla.as_code()).collect();
        r.sort_unstable();
        r.dedup();
        inf.reglas = r;
    }
    inf.declarado = Some(leido.declarado.clone());

    let doc = match calcular(leido.cuerpo) {
        Ok(d) => d,
        Err(e) => {
            inf.error = Some(e.to_string());
            return inf;
        }
    };
    // Los calculados como valores planos, para compararlos campo a campo.
    let calc = DocumentoDeclarado::from(&doc);
    let c = &calc.totales;
    let d = &leido.declarado;
    let dif = &mut inf.diferencias;
    comparar("LineExtensionAmount", c.valor_bruto, d.valor_bruto, dif);
    comparar(
        "TaxExclusiveAmount",
        c.base_imponible,
        d.base_imponible,
        dif,
    );
    comparar(
        "TaxInclusiveAmount",
        c.total_con_impuestos,
        d.total_con_impuestos,
        dif,
    );
    comparar(
        "AllowanceTotalAmount",
        c.total_descuentos,
        d.total_descuentos,
        dif,
    );
    comparar("ChargeTotalAmount", c.total_cargos, d.total_cargos, dif);
    comparar("PrepaidAmount", c.total_anticipos, d.total_anticipos, dif);
    comparar("PayableAmount", c.total_a_pagar, d.total_a_pagar, dif);
    for (i, (lc, ld)) in c.lineas.iter().zip(&d.lineas).enumerate() {
        comparar(
            &format!("línea {} LineExtensionAmount", i + 1),
            lc.valor,
            ld.valor,
            dif,
        );
        // `calcular` reordena los impuestos (orden canónico): se comparan por tributo.
        for sd in &ld.impuestos {
            match lc.impuestos.iter().find(|sc| sc.tributo == sd.tributo) {
                Some(sc) => comparar(
                    &format!("línea {} {} TaxAmount", i + 1, sc.tributo),
                    sc.valor,
                    sd.valor,
                    dif,
                ),
                None => dif.push(format!(
                    "línea {} {}: ausente en el cálculo",
                    i + 1,
                    sd.tributo
                )),
            }
        }
    }
    // TaxTotal informativos en cero (tributo sin líneas): no se comparan.
    let en_lineas: BTreeSet<Tributo> = d
        .lineas
        .iter()
        .flat_map(|l| &l.impuestos)
        .map(|s| s.tributo)
        .collect();
    let cabecera: Vec<TotalTributo> = d
        .impuestos
        .iter()
        .filter(|t| {
            let cero_informativo = !en_lineas.contains(&t.tributo)
                && t.valor.is_zero()
                && t.subtotales
                    .iter()
                    .all(|s| s.valor.is_zero() && s.base.is_zero());
            if cero_informativo {
                inf.notas.push(format!(
                    "TaxTotal {} en cero sin líneas: informativo, no se compara",
                    t.tributo
                ));
            }
            !cero_informativo
        })
        .cloned()
        .collect();
    comparar_tributos("TaxTotal", &c.impuestos, &cabecera, &mut inf.diferencias);
    comparar_tributos(
        "WithholdingTaxTotal",
        &c.retenciones,
        &d.retenciones,
        &mut inf.diferencias,
    );
    inf.calculado = Some(calc.totales);
    inf.documento = Some(doc);
    inf
}

fn mostrar(archivo: &str, inf: &Informe) -> String {
    format!(
        "{archivo}\n  error: {:?}\n  diferencias: {:#?}\n  reglas (declarado): {:?}\n  notas: {:#?}",
        inf.error, inf.diferencias, inf.reglas, inf.notas
    )
}

/// Exige reproducción exacta y fija las reglas que incumple el XML declarado.
fn exacto(archivo: &str, reglas: &[&str]) {
    let inf = informe(archivo);
    assert!(
        inf.error.is_none() && inf.diferencias.is_empty(),
        "{}",
        mostrar(archivo, &inf)
    );
    assert_eq!(inf.reglas, reglas, "{}", mostrar(archivo, &inf));
    let dif = a_xml::comparar(&inf);
    assert!(dif.is_empty(), "{archivo} (XML generado): {dif:#?}");
}

/// Ejemplos anteriores a la versión 1.8 que restan el anticipo de
/// `PayableAmount`. Todo lo demás se reproduce exacto, y el `PayableAmount`
/// del XML es exactamente el calculado menos `PrepaidAmount`.
fn exacto_salvo_anticipo(archivo: &str, reglas: &[&str]) {
    let inf = informe(archivo);
    assert!(inf.error.is_none(), "{}", mostrar(archivo, &inf));
    assert_eq!(inf.diferencias.len(), 1, "{}", mostrar(archivo, &inf));
    assert!(
        inf.diferencias[0].starts_with("PayableAmount"),
        "{}",
        mostrar(archivo, &inf)
    );
    let (Some(c), Some(d)) = (&inf.calculado, &inf.declarado) else {
        panic!("sin totales")
    };
    assert!(!d.total_anticipos.is_zero());
    assert_eq!(
        d.total_a_pagar,
        c.total_a_pagar - d.total_anticipos,
        "{}",
        mostrar(archivo, &inf)
    );
    assert_eq!(inf.reglas, reglas, "{}", mostrar(archivo, &inf));
}

macro_rules! ejemplos {
    ($( $(#[$m:meta])* $f:ident: $modo:ident($archivo:literal, [$($r:literal),*]); )+) => {
        $( $(#[$m])* #[test] fn $f() { $modo($archivo, &[$($r),*]); } )+
    };
}

// INC (04) e ICA (03) en cero en la cabecera sin ninguna línea: FAS01b.
ejemplos! {
    generica: exacto("Generica.xml", ["FAS01"]);
    consumidor_final: exacto("Consumidor Final.xml", ["FAS01"]);
    exento_de_iva: exacto("Exento de IVA.xml", []);
    excluido_de_iva: exacto("Excluido de IVA.xml", []);
    muestras_gratis: exacto("Ejemplificacion Muestras Gratis.xml", []);
    propina: exacto("Ejemplificacion Propina.xml", []);
    credit_note: exacto("CreditNote.xml", ["FAS01"]);
    debit_note: exacto("DebitNote.xml", ["FAS01"]);
    nota_credito_sin_referencia: exacto("Ejemplificacion nota credito sin referencia a factura.xml", []);
    nota_debito_sin_referencia: exacto("Ejemplificacion nota debito sin referencia a factura.xml", ["FAS01"]);
    factura_otra_moneda: exacto("Factura otra Moneda.xml", []);
    cambio_otra_moneda: exacto("Ejemplificacion cambio otra Moneda.xml", []);
    otra_moneda_custom_tag: exacto("Ejemplificacion otra Moneda  UBLExtension-CustomTagGneral-InvoiceLine.xml", []);
    compra_venta_divisas: exacto("Compra o Venta de Divisas.xml", []);
    transporte_de_carga: exacto("Transporte de Carga.xml", []);
    estabilidad_fiscal: exacto("Ejemplificación Impuesto especial para la estabilidad fiscal.xml", []);

    servicios: exacto_salvo_anticipo("Servicios.xml", ["FAS01", "FAU14"]);
    excluidos_exentos: exacto_salvo_anticipo("ExcluidosExentos.xml", ["FAS01", "FAU14"]);
    generica_pago_anticipado: exacto_salvo_anticipo("GenericaPagoAnticipado.xml", ["FAS01", "FAU14"]);
    emisor_autoretenedor: exacto_salvo_anticipo("EmisorAutoretenedor.xml", ["FAS01", "FAU14"]);
    exportacion: exacto_salvo_anticipo("Exportacion.xml", ["FAS01", "FAU14"]);
    mandatos: exacto_salvo_anticipo("Mandatos.xml", ["FAS01", "FAU14"]);
}

// Variante estricta de los ejemplos con anticipo: falla por diseño.
ejemplos! {
    #[ignore = "XML anterior a la v1.8: PayableAmount 14024.07 = 15024.07 - PrepaidAmount 1000.00; el anexo 1.9 (§11.9.2, FAU14) no resta anticipos y FAU14 da 15024.07"]
    servicios_estricto: exacto("Servicios.xml", ["FAS01", "FAU14"]);
    #[ignore = "XML anterior a la v1.8: PayableAmount 11600.06 = 12600.06 - PrepaidAmount 1000.00; FAU14 (anexo 1.9) da 12600.06"]
    excluidos_exentos_estricto: exacto("ExcluidosExentos.xml", ["FAS01", "FAU14"]);
    #[ignore = "XML anterior a la v1.8: PayableAmount 14024.07 = 15024.07 - PrepaidAmount 1000.00; FAU14 (anexo 1.9) da 15024.07"]
    generica_pago_anticipado_estricto: exacto("GenericaPagoAnticipado.xml", ["FAS01", "FAU14"]);
    #[ignore = "XML anterior a la v1.8: PayableAmount 14054.07 = 15054.07 - PrepaidAmount 1000.00; FAU14 (anexo 1.9) da 15054.07"]
    emisor_autoretenedor_estricto: exacto("EmisorAutoretenedor.xml", ["FAS01", "FAU14"]);
}

// XML de la DIAN cuyos totales no cuadran con sus propias líneas (ni con holgura).
ejemplos! {
    #[ignore = "XML inconsistente: línea 1 declara LineExtensionAmount 12600.06 con PriceAmount 18900.00 x 1 y sin AllowanceCharge (FAV06); la línea 2 (ingreso de terceros, 100000.00 + IVA 19000.00) no suma a LegalMonetaryTotal ni a TaxTotal; LineExtensionAmount XML 12600.06 vs Σ líneas 112600.06"]
    generica_ingresos_terceros: exacto("Generica ingresos terceros.xml", ["FAS01", "FAU02", "FAU04", "FAV06", "FE-SUBTOTALES"]);
    #[ignore = "XML inconsistente: AllowanceTotalAmount 59000.00 sin ningún AllowanceCharge global (FAU08); línea 1 LineExtensionAmount 250000.00 con 300000.00 x 1 sin descuento y línea 3 1410000.00 con 1400000.00 x 1 sin cargo (FAV06); falta el TaxTotal del INC bolsas (22) de la línea 6 (FAS01); TaxInclusiveAmount 2062060.00 vs LineExtension 1720000.00 + IVA 342000.00 = 2062000.00 (FAU06)"]
    multiples_adquirientes: exacto("Multiples Adquirientes.xml", ["FAS01", "FAU06", "FAU08", "FAU14", "FAV06"]);
    #[ignore = "Fuera de alcance (combustibles 23/24) y XML anterior a la v1.8: la cabecera agrupa los nominales en un subtotal con PerUnitAmount 6030.00 / 4000.00 (suma de dos líneas de 3015.00 / 2000.00), y PayableAmount 25054.07 = 26054.07 - PrepaidAmount 1000.00"]
    combustible: exacto("Combustible.xml", ["FAS01", "FAS07", "FAU14", "FE-SUBTOTALES"]);
}

/// Ejemplos con tributos de fórmula especial (IBUA, ICUI, INPP, ICL nominal):
/// fuera del alcance de la Fase 1. El cálculo los rechaza con un error tipado.
#[test]
fn fuera_de_alcance_rechazados() {
    for (archivo, tributo) in [
        ("ejemplificacionIBUA.xml", "34"),
        ("ejemplificacionIBUA-1.xml", "34"),
        ("ejemplificacionIBUA-2.xml", "34"),
        ("ejemplificacionIBUA-3.xml", "34"),
        ("ejemplificacionICUI.xml", "35"),
        ("ejemplificacionICUI-1.xml", "35"),
        ("ejemplificacionINPP.xml", "33"),
        ("Ejemplificacion Licores-ICL.xml", "32"),
        ("Ejemplificacion Licores-ICL-1.xml", "32"),
        ("Ejemplificacion Licores-ICL-2.xml", "32"),
        ("Ejemplicacion Impuestos Saludables.xml", "35"),
        ("CreditNote impuestos salidables.xml", "32"),
        ("DebitNote impuestos salidables.xml", "35"),
    ] {
        let inf = informe(archivo);
        let esperado = format!("el tributo {tributo} no está soportado");
        assert!(
            inf.error.as_deref().is_some_and(|e| e.contains(&esperado)),
            "{}",
            mostrar(archivo, &inf)
        );
    }
    // Licores.xml informa dos ZZ (porcentual y nominal) en la misma línea.
    let inf = informe("Ejemplificacion Licores.xml");
    assert!(
        inf.error
            .as_deref()
            .is_some_and(|e| e.contains("ZZ está repetido")),
        "{}",
        mostrar("Licores", &inf)
    );
}

/// Clasificación de los 39 XML de documentos de la carpeta (los 5 eventos
/// RADIAN de la subcarpeta quedan para la Fase 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Categoria {
    /// Reproducido exacto (`exacto`).
    Exacto,
    /// Exacto salvo `PayableAmount`, que resta el anticipo (anterior a v1.8).
    SalvoAnticipo,
    /// El propio XML de la DIAN no cuadra (prueba ignorada con los números).
    Inconsistente,
    /// Tributo fuera del alcance de la Fase 1 (IBUA, ICUI, INPP, ICL, combustibles).
    FueraDeAlcance,
}

const CLASIFICACION: &[(&str, Categoria)] = &[
    ("CreditNote.xml", Categoria::Exacto),
    ("Compra o Venta de Divisas.xml", Categoria::Exacto),
    ("Consumidor Final.xml", Categoria::Exacto),
    ("DebitNote.xml", Categoria::Exacto),
    ("Ejemplificacion Muestras Gratis.xml", Categoria::Exacto),
    ("Ejemplificacion Propina.xml", Categoria::Exacto),
    ("Ejemplificacion cambio otra Moneda.xml", Categoria::Exacto),
    (
        "Ejemplificacion nota credito sin referencia a factura.xml",
        Categoria::Exacto,
    ),
    (
        "Ejemplificacion nota debito sin referencia a factura.xml",
        Categoria::Exacto,
    ),
    (
        "Ejemplificacion otra Moneda  UBLExtension-CustomTagGneral-InvoiceLine.xml",
        Categoria::Exacto,
    ),
    (
        "Ejemplificación Impuesto especial para la estabilidad fiscal.xml",
        Categoria::Exacto,
    ),
    ("Excluido de IVA.xml", Categoria::Exacto),
    ("Exento de IVA.xml", Categoria::Exacto),
    ("Factura otra Moneda.xml", Categoria::Exacto),
    ("Generica.xml", Categoria::Exacto),
    ("Transporte de Carga.xml", Categoria::Exacto),
    ("EmisorAutoretenedor.xml", Categoria::SalvoAnticipo),
    ("ExcluidosExentos.xml", Categoria::SalvoAnticipo),
    ("Exportacion.xml", Categoria::SalvoAnticipo),
    ("GenericaPagoAnticipado.xml", Categoria::SalvoAnticipo),
    ("Mandatos.xml", Categoria::SalvoAnticipo),
    ("Servicios.xml", Categoria::SalvoAnticipo),
    ("Generica ingresos terceros.xml", Categoria::Inconsistente),
    ("Multiples Adquirientes.xml", Categoria::Inconsistente),
    ("Combustible.xml", Categoria::FueraDeAlcance),
    (
        "CreditNote impuestos salidables.xml",
        Categoria::FueraDeAlcance,
    ),
    (
        "DebitNote impuestos salidables.xml",
        Categoria::FueraDeAlcance,
    ),
    (
        "Ejemplicacion Impuestos Saludables.xml",
        Categoria::FueraDeAlcance,
    ),
    (
        "Ejemplificacion Licores-ICL-1.xml",
        Categoria::FueraDeAlcance,
    ),
    (
        "Ejemplificacion Licores-ICL-2.xml",
        Categoria::FueraDeAlcance,
    ),
    ("Ejemplificacion Licores-ICL.xml", Categoria::FueraDeAlcance),
    ("Ejemplificacion Licores.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionIBUA-1.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionIBUA-2.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionIBUA-3.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionIBUA.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionICUI-1.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionICUI.xml", Categoria::FueraDeAlcance),
    ("ejemplificacionINPP.xml", Categoria::FueraDeAlcance),
];

/// La tabla coincide, como conjunto, con los XML de la carpeta.
#[test]
fn todos_los_ejemplos_clasificados() {
    let en_carpeta: BTreeSet<String> = std::fs::read_dir(carpeta())
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".xml"))
                .collect()
        })
        .unwrap_or_default();
    let en_tabla: BTreeSet<String> = CLASIFICACION.iter().map(|(a, _)| (*a).to_owned()).collect();
    assert_eq!(
        en_tabla.len(),
        CLASIFICACION.len(),
        "archivos repetidos en la tabla"
    );
    assert_eq!(en_carpeta.len(), 39);
    assert_eq!(en_carpeta, en_tabla);
}

/// Cada categoría corresponde al comportamiento real del ejemplo.
#[test]
fn clasificacion_coincide_con_el_calculo() {
    for (archivo, categoria) in CLASIFICACION {
        let inf = informe(archivo);
        let ok = match categoria {
            Categoria::Exacto => inf.error.is_none() && inf.diferencias.is_empty(),
            Categoria::SalvoAnticipo => {
                inf.error.is_none()
                    && inf.diferencias.len() == 1
                    && inf.diferencias[0].starts_with("PayableAmount")
            }
            Categoria::Inconsistente => inf.error.is_none() && !inf.diferencias.is_empty(),
            Categoria::FueraDeAlcance => inf.error.is_some() || archivo.starts_with("Combustible"),
        };
        assert!(ok, "{categoria:?}: {}", mostrar(archivo, &inf));
    }
}

/// Imprime el informe de los 39 ejemplos: `cargo test -p fe-domain --test
/// ejemplos_dian -- --ignored --nocapture informe_completo`.
#[test]
#[ignore = "reporte manual"]
fn informe_completo() {
    let mut archivos: Vec<_> = std::fs::read_dir(carpeta())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".xml"))
        .collect();
    archivos.sort();
    for a in &archivos {
        println!("{}\n", mostrar(a, &informe(a)));
    }
}

/// Fase 2: XML generado con `fe-ubl` a partir del cálculo de cada ejemplo.
#[allow(clippy::unwrap_used)]
mod a_xml {
    use super::{Informe, Nodo, Totales, comun, dec};
    use fe_domain::catalogos::{
        ConceptoNotaCredito, ConceptoNotaDebito, Moneda, Pais, RegimenTributario,
        ResponsabilidadFiscal, TipoDocumentoIdentidad, TipoFactura, TipoOperacionFactura,
        TipoOperacionNotaCredito, TipoOperacionNotaDebito, TipoOrganizacion,
    };
    use fe_domain::{
        Cufe, Direccion, Documento, Encabezado, Factura, FechaHora, Identificacion, NotaCredito,
        NotaDebito, ReferenciaFactura, Tercero, calcular_dv,
    };
    use fe_ubl::{Ambiente, ContextoEmision, Numeracion, Periodo, SecretoCufe};
    use rust_decimal::Decimal;
    use time::macros::{date, datetime};

    // Secretos **ficticios** de prueba (no son reales).
    const CLAVE: &str = "clave-ficticia-de-pruebas";
    const PIN: &str = "00000";

    fn nit(n: &str) -> Identificacion {
        Identificacion::nueva(TipoDocumentoIdentidad::Nit, n, calcular_dv(n)).unwrap()
    }

    fn tercero(n: &str, nombre: &str) -> Tercero {
        Tercero {
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
            identificacion: nit(n),
            razon_social: nombre.into(),
            regimen: RegimenTributario::Iva,
            responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
            direccion: Some(Direccion {
                pais: Pais::CO,
                departamento: fe_domain::catalogos::Departamento::try_from("11").ok(),
                municipio: fe_domain::catalogos::Municipio::try_from("11001").ok(),
                linea: "Calle 1 # 2-3".into(),
                codigo_postal: None,
            }),
            correo: None,
        }
    }

    fn encabezado(numero: &str) -> Encabezado {
        Encabezado {
            numero: numero.into(),
            emision: FechaHora::nueva(datetime!(2026-12-18 08:00:00 -5)).unwrap(),
            moneda: Moneda::COP,
            emisor: tercero("900508908", "Emisor de prueba"),
            adquirente: tercero("900108281", "Adquirente de prueba"),
            medios_pago: vec![fe_domain::MedioPago {
                forma: fe_domain::catalogos::FormaPago::Contado,
                medio: fe_domain::catalogos::CodigoMedioPago::try_from("10").unwrap(),
                vencimiento: None,
            }],
            notas: vec![],
        }
    }

    fn contexto() -> ContextoEmision {
        ContextoEmision {
            ambiente: Ambiente::Pruebas,
            software_id: "software-de-prueba".into(),
            proveedor: nit("900508908"),
            numeracion: Some(Numeracion {
                resolucion: "18760000001".into(),
                vigencia_desde: date!(2026 - 01 - 01),
                vigencia_hasta: date!(2027 - 12 - 31),
                prefijo: Some("SETP".into()),
                desde: 1,
                hasta: 999_999_999,
            }),
            periodo: Some(Periodo {
                inicio: date!(2026 - 11 - 01),
                fin: date!(2026 - 11 - 30),
            }),
        }
    }

    fn referencia() -> ReferenciaFactura {
        ReferenciaFactura {
            numero: "SETP990000001".into(),
            cufe: Cufe::desde_sha384(&[7; 48]),
            fecha: date!(2026 - 12 - 01),
            tipo: TipoFactura::Venta,
        }
    }

    /// Genera el XML y devuelve (texto, ¿usa clave técnica?).
    fn generar(inf: &Informe, doc: Documento) -> Result<(String, bool), String> {
        let clave = fe_crypto::ClaveTecnica::nueva(CLAVE.into()).unwrap();
        let pin = fe_crypto::PinSoftware::nuevo(PIN.into()).unwrap();
        let ctx = contexto();
        let cuerpo = doc.into_cuerpo();
        let e = |e: fe_domain::ErrorDominio| e.to_string();
        let x = match inf.raiz.as_str() {
            "Invoice" => {
                let f = Factura::nueva(
                    encabezado("SETP990000002"),
                    TipoFactura::Venta,
                    TipoOperacionFactura::Estandar,
                    None,
                    cuerpo,
                )
                .map_err(e)?;
                return fe_ubl::generar_factura(&f, &ctx, &clave, &pin)
                    .map(|x| (String::from_utf8(x.into_xml()).unwrap(), true))
                    .map_err(|e| e.to_string());
            }
            "CreditNote" => {
                let con_ref = inf.customization != "22";
                let n = NotaCredito::nueva(
                    encabezado("NC1"),
                    if con_ref {
                        TipoOperacionNotaCredito::ConReferencia
                    } else {
                        TipoOperacionNotaCredito::SinReferencia
                    },
                    ConceptoNotaCredito::DevolucionParcial,
                    con_ref.then(referencia),
                    cuerpo,
                )
                .map_err(e)?;
                fe_ubl::generar_nota_credito(&n, &ctx, &pin)
            }
            _ => {
                let con_ref = inf.customization != "32";
                let n = NotaDebito::nueva(
                    encabezado("ND1"),
                    if con_ref {
                        TipoOperacionNotaDebito::ConReferencia
                    } else {
                        TipoOperacionNotaDebito::SinReferencia
                    },
                    ConceptoNotaDebito::Intereses,
                    con_ref.then(referencia),
                    cuerpo,
                )
                .map_err(e)?;
                fe_ubl::generar_nota_debito(&n, &ctx, &pin)
            }
        };
        x.map(|x| (String::from_utf8(x.into_xml()).unwrap(), false))
            .map_err(|e| e.to_string())
    }

    fn valor(n: &Nodo, ruta: &[&str]) -> Decimal {
        n.texto_en(ruta).map_or(Decimal::ZERO, |t| dec(t).unwrap())
    }

    /// Diferencias entre el XML generado y los totales declarados del XML
    /// oficial (vacío = cuadra), más la verificación del CUFE/CUDE.
    pub(super) fn comparar(inf: &Informe) -> Vec<String> {
        let (Some(doc), Some(d)) = (inf.documento.clone(), inf.declarado.as_ref()) else {
            return vec!["sin documento".into()];
        };
        let (xml, usa_clave) = match generar(inf, doc) {
            Ok(x) => x,
            Err(e) => return vec![format!("generar: {e}")],
        };
        let mut dif = Vec::new();
        let clave = fe_crypto::ClaveTecnica::nueva(CLAVE.into()).unwrap();
        let pin = fe_crypto::PinSoftware::nuevo(PIN.into()).unwrap();
        let secreto = if usa_clave {
            SecretoCufe::ClaveTecnica(&clave)
        } else {
            SecretoCufe::Pin(&pin)
        };
        if let Err(e) = fe_ubl::verificar_cufe(&xml, secreto) {
            dif.push(format!("verificar_cufe: {e}"));
        }
        let raiz = comun::leer(&xml).unwrap();
        let t = raiz
            .ruta(&["LegalMonetaryTotal"])
            .or_else(|| raiz.ruta(&["RequestedMonetaryTotal"]))
            .unwrap();
        let mut cmp = |campo: &str, x: Decimal, o: Decimal| {
            if x != o {
                dif.push(format!("{campo}: generado {x}, oficial {o}"));
            }
        };
        let Totales {
            valor_bruto,
            base_imponible,
            total_con_impuestos,
            total_descuentos,
            total_cargos,
            total_anticipos,
            total_a_pagar,
            ..
        } = d;
        cmp(
            "LineExtensionAmount",
            valor(t, &["LineExtensionAmount"]),
            *valor_bruto,
        );
        cmp(
            "TaxExclusiveAmount",
            valor(t, &["TaxExclusiveAmount"]),
            *base_imponible,
        );
        cmp(
            "TaxInclusiveAmount",
            valor(t, &["TaxInclusiveAmount"]),
            *total_con_impuestos,
        );
        cmp(
            "AllowanceTotalAmount",
            valor(t, &["AllowanceTotalAmount"]),
            *total_descuentos,
        );
        cmp(
            "ChargeTotalAmount",
            valor(t, &["ChargeTotalAmount"]),
            *total_cargos,
        );
        cmp(
            "PrepaidAmount",
            valor(t, &["PrepaidAmount"]),
            *total_anticipos,
        );
        cmp(
            "PayableAmount",
            valor(t, &["PayableAmount"]),
            *total_a_pagar,
        );
        let etiqueta = format!("{}Line", inf.raiz);
        let lineas: Vec<&Nodo> = raiz.todos(&etiqueta).collect();
        cmp(
            "número de líneas",
            Decimal::from(lineas.len()),
            Decimal::from(d.lineas.len()),
        );
        for (i, (xl, dl)) in lineas.iter().zip(&d.lineas).enumerate() {
            cmp(
                &format!("línea {} LineExtensionAmount", i + 1),
                valor(xl, &["LineExtensionAmount"]),
                dl.valor,
            );
        }
        // TaxTotal de cabecera generados: cada uno igual al declarado del
        // mismo tributo.
        for tt in raiz.todos("TaxTotal") {
            let id = tt
                .texto_en(&["TaxSubtotal", "TaxCategory", "TaxScheme", "ID"])
                .unwrap_or_default();
            let decl = d
                .impuestos
                .iter()
                .find(|x| x.tributo.as_code() == id)
                .map_or(Decimal::ZERO, |x| x.valor);
            cmp(&format!("TaxTotal {id}"), valor(tt, &["TaxAmount"]), decl);
        }
        dif
    }
}
