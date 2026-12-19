//! Pruebas unitarias de cada regla de cálculo y validación, por la API pública.
// Crate de pruebas: `unwrap` en las funciones auxiliares es intencional.
#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use fe_domain::catalogos::{CodigoDescuentoCargo, TipoPrecioReferencia, Tributo, UnidadMedida};
use fe_domain::{
    Anticipo, ClaseDescuentoCargo, Cuerpo, DescuentoCargo, ErrorDominio, Impuesto, Linea,
    MuestraGratis, Regla, Retencion, Tarifa, Ubicacion, ValorDescuentoCargo, calcular,
    validar_totales,
};
use fe_domain::{Documento, DocumentoDeclarado};
use rust_decimal::Decimal;

/// Totales de un documento propio como valores declarados (alterables).
fn decl(doc: &Documento) -> DocumentoDeclarado {
    DocumentoDeclarado::from(doc)
}

fn d(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

fn linea(cantidad: &str, precio: &str) -> Linea {
    Linea {
        descripcion: "x".into(),
        cantidad: d(cantidad),
        unidad: UnidadMedida::UNIDAD,
        precio_unitario: d(precio),
        descuentos_cargos: vec![],
        impuestos: vec![],
        muestra_gratis: None,
    }
}

fn pct(t: Tributo, p: &str) -> Impuesto {
    Impuesto {
        tributo: t,
        tarifa: Tarifa::Porcentaje(d(p)),
        base_gravable: None,
    }
}

fn iva(p: &str) -> Impuesto {
    pct(Tributo::Iva, p)
}

fn fijo(clase: ClaseDescuentoCargo, valor: &str, base: Option<&str>) -> DescuentoCargo {
    DescuentoCargo {
        clase,
        codigo: None,
        motivo: None,
        valor: ValorDescuentoCargo::Fijo {
            valor: d(valor),
            base: base.map(d),
        },
    }
}

fn cuerpo(lineas: Vec<Linea>) -> Cuerpo {
    Cuerpo {
        lineas,
        ..Cuerpo::default()
    }
}

fn error_de(c: Cuerpo) -> ErrorDominio {
    calcular(c).unwrap_err()
}

#[test]
fn fav06_cantidad_por_precio_menos_descuentos_mas_cargos() {
    // Generica.xml, línea 1: 18900 - 6299.94 = 12600.06; IVA 19% = 2394.0114 -> 2394.01.
    let mut l = linea("1", "18900.00");
    l.descuentos_cargos.push(fijo(
        ClaseDescuentoCargo::Descuento,
        "6299.94",
        Some("18900.00"),
    ));
    l.impuestos.push(iva("19"));
    let doc = calcular(cuerpo(vec![l])).unwrap();
    let tl = &doc.totales().lineas()[0];
    assert_eq!(tl.valor(), d("12600.06"));
    assert_eq!(tl.impuestos()[0].valor(), d("2394.01"));
    assert!(validar_totales(&decl(&doc)).is_ok());

    // Cantidad 10 x 100000 + cargo 10000 - descuento 25%.
    let mut l = linea("10", "100000");
    l.descuentos_cargos.push(DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: None,
        motivo: None,
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d("25"),
            base: None,
        },
    });
    l.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Cargo, "10000", None));
    let doc = calcular(cuerpo(vec![l])).unwrap();
    assert_eq!(
        doc.totales().lineas()[0].descuentos_cargos(),
        vec![d("250000.00"), d("10000.00")]
    );
    assert_eq!(doc.totales().lineas()[0].valor(), d("760000.00"));
}

#[test]
fn half_even_en_linea_e_impuesto() {
    let doc = calcular(cuerpo(vec![linea("1", "0.125"), linea("1", "0.135")])).unwrap();
    assert_eq!(doc.totales().lineas()[0].valor(), d("0.12"));
    assert_eq!(doc.totales().lineas()[1].valor(), d("0.14"));
    assert_eq!(doc.totales().valor_bruto(), d("0.26"));

    // 10.50 x 5% = 0.525 -> 0.52; 10.70 x 5% = 0.535 -> 0.54.
    let mut a = linea("1", "10.50");
    a.impuestos.push(iva("5"));
    let mut b = linea("1", "10.70");
    b.impuestos.push(iva("5"));
    let doc = calcular(cuerpo(vec![a, b])).unwrap();
    assert_eq!(doc.totales().lineas()[0].impuestos()[0].valor(), d("0.52"));
    assert_eq!(doc.totales().lineas()[1].impuestos()[0].valor(), d("0.54"));
    // Cabecera: suma de los ya redondeados (1.06), no round(21.20 x 5%) = 1.06 por casualidad.
    assert_eq!(doc.totales().impuestos()[0].valor(), d("1.06"));
    assert_eq!(
        doc.totales().impuestos()[0].subtotales()[0].base(),
        d("21.20")
    );
}

#[test]
fn cabecera_es_suma_de_lineas_redondeadas() {
    // 0.07 x 19% = 0.0133 -> 0.01 por línea; 3 líneas suman 0.03, mientras que
    // redondear sobre la base total daría round(0.21 x 19%) = round(0.0399) = 0.04.
    let lineas = (0..3)
        .map(|_| {
            let mut l = linea("1", "0.07");
            l.impuestos.push(iva("19"));
            l
        })
        .collect();
    let doc = calcular(cuerpo(lineas)).unwrap();
    assert_eq!(doc.totales().impuestos()[0].valor(), d("0.03"));
    assert_eq!(doc.totales().total_con_impuestos(), d("0.24"));
    assert!(validar_totales(&decl(&doc)).is_ok());
}

#[test]
fn un_subtotal_por_tributo_y_tarifa() {
    let mut a = linea("1", "100");
    a.impuestos.push(iva("19"));
    let mut b = linea("1", "200");
    b.impuestos.push(iva("19.00"));
    let mut c = linea("1", "300");
    c.impuestos.push(iva("5"));
    c.impuestos.push(pct(Tributo::Ica, "9.66"));
    let doc = calcular(cuerpo(vec![a, b, c])).unwrap();
    let t = &doc.totales().impuestos();
    assert_eq!(t.len(), 2, "IVA e ICA");
    assert_eq!(t[0].tributo(), Tributo::Iva);
    assert_eq!(t[0].subtotales().len(), 2);
    assert_eq!(t[0].subtotales()[0].base(), d("300.00"));
    assert_eq!(t[0].subtotales()[0].valor(), d("15.00"));
    assert_eq!(t[0].subtotales()[1].base(), d("300.00"));
    assert_eq!(t[0].subtotales()[1].valor(), d("57.00"));
    assert_eq!(t[0].valor(), d("72.00"));
    // ICA por mil: 300 x 9.66 / 1000 = 2.898 -> 2.90.
    assert_eq!(t[1].valor(), d("2.90"));
    // FAU04: la base de la línea 3 cuenta una sola vez aunque tenga IVA e ICA.
    assert_eq!(doc.totales().base_imponible(), d("600.00"));
}

#[test]
fn muestra_gratis() {
    // Ejemplificacion Muestras Gratis.xml.
    let mut l = linea("1", "0");
    l.muestra_gratis = Some(MuestraGratis {
        tipo: TipoPrecioReferencia::ValorComercial,
        valor: d("1000000"),
    });
    l.impuestos.push(iva("19"));
    let doc = calcular(cuerpo(vec![l])).unwrap();
    let t = &doc.totales();
    assert_eq!(t.lineas()[0].valor(), d("0"));
    assert_eq!(t.lineas()[0].impuestos()[0].base(), d("1000000"));
    assert_eq!(t.valor_bruto(), d("0"));
    assert_eq!(t.base_imponible(), d("1000000"));
    assert_eq!(t.total_con_impuestos(), d("190000"));
    assert_eq!(t.total_a_pagar(), d("190000"));
    assert!(validar_totales(&decl(&doc)).is_ok());
}

#[test]
fn base_gravable_explicita() {
    // FAX05: la base es responsabilidad del emisor (Generica.xml línea 2: 187.50 al 16%).
    let mut l = linea("1", "1000");
    l.impuestos.push(Impuesto {
        tributo: Tributo::Iva,
        tarifa: Tarifa::Porcentaje(d("16")),
        base_gravable: Some(d("187.50")),
    });
    let doc = calcular(cuerpo(vec![l])).unwrap();
    assert_eq!(doc.totales().lineas()[0].impuestos()[0].valor(), d("30.00"));
    assert_eq!(doc.totales().base_imponible(), d("187.50"));
}

#[test]
fn nominal_por_cantidad() {
    // FAX07 nominal: PerUnitAmount x InvoicedQuantity (Consumidor Final.xml: 30 x 2 = 60).
    let mut l = linea("2", "0");
    l.muestra_gratis = Some(MuestraGratis {
        tipo: TipoPrecioReferencia::OtroValor,
        valor: d("2"),
    });
    l.impuestos.push(Impuesto {
        tributo: Tributo::IncBolsas,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("30"),
        },
        base_gravable: None,
    });
    let doc = calcular(cuerpo(vec![l])).unwrap();
    let s = &doc.totales().lineas()[0].impuestos()[0];
    assert_eq!(s.valor(), d("60"));
    assert_eq!(s.base(), d("2"), "unidades gravadas");
    assert_eq!(
        doc.totales().base_imponible(),
        d("0"),
        "los nominales no suman a TaxExclusiveAmount"
    );
    assert_eq!(doc.totales().total_con_impuestos(), d("60"));
    assert!(validar_totales(&decl(&doc)).is_ok());
}

#[test]
fn excluido_y_exento() {
    let excluido = linea("1", "50000");
    let mut exento = linea("1", "50000");
    exento.impuestos.push(iva("0"));
    let doc = calcular(cuerpo(vec![excluido, exento])).unwrap();
    assert_eq!(
        doc.totales().base_imponible(),
        d("50000"),
        "solo el exento suma"
    );
    assert_eq!(doc.totales().impuestos()[0].valor(), d("0"));
    assert_eq!(doc.totales().total_a_pagar(), d("100000"));
}

#[test]
fn globales_anticipos_retenciones_y_redondeo() {
    let mut l = linea("1", "1000000");
    l.impuestos.push(iva("19"));
    let mut c = cuerpo(vec![l]);
    c.descuentos_cargos.push(DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: Some(CodigoDescuentoCargo::DescuentoCondicionado),
        motivo: None,
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d("1.5"),
            base: None,
        },
    });
    c.descuentos_cargos.push(DescuentoCargo {
        clase: ClaseDescuentoCargo::Cargo,
        codigo: Some(CodigoDescuentoCargo::RecargoCondicionado),
        motivo: Some("Propina".into()),
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d("10"),
            base: Some(d("1000000")),
        },
    });
    c.anticipos.push(Anticipo {
        valor: d("500000"),
        fecha: None,
    });
    c.retenciones.push(Retencion {
        tributo: Tributo::ReteRenta,
        porcentaje: d("2.5"),
        base: d("1000000"),
    });
    c.retenciones.push(Retencion {
        tributo: Tributo::ReteIca,
        porcentaje: d("9.66"),
        base: d("1000000"),
    });
    c.redondeo = d("-0.40");
    let doc = calcular(c).unwrap();
    let t = &doc.totales();
    assert_eq!(t.total_descuentos(), d("15000"));
    assert_eq!(t.total_cargos(), d("100000"));
    assert_eq!(t.total_con_impuestos(), d("1190000"));
    assert_eq!(t.total_anticipos(), d("500000"));
    // FAU14: el anticipo y las retenciones no restan.
    assert_eq!(t.total_a_pagar(), d("1274999.60"));
    assert_eq!(t.retenciones().len(), 2);
    assert_eq!(t.retenciones()[0].tributo(), Tributo::ReteRenta);
    assert_eq!(t.retenciones()[0].valor(), d("25000"));
    assert_eq!(t.retenciones()[1].valor(), d("9660"), "ReteICA por mil");
    assert!(validar_totales(&decl(&doc)).is_ok());
}

#[test]
fn errores_de_dominio() {
    assert_eq!(error_de(cuerpo(vec![])), ErrorDominio::SinLineas);
    assert_eq!(
        error_de(cuerpo(vec![linea("0", "1")])),
        ErrorDominio::CantidadNoPositiva {
            ubicacion: Ubicacion::Linea(1)
        }
    );
    assert!(matches!(
        error_de(cuerpo(vec![linea("1", "1"), linea("-1", "1")])),
        ErrorDominio::CantidadNoPositiva {
            ubicacion: Ubicacion::Linea(2)
        }
    ));
    assert!(matches!(
        error_de(cuerpo(vec![linea("1", "-1")])),
        ErrorDominio::MontoNegativo {
            campo: "PriceAmount",
            ..
        }
    ));
    assert!(matches!(
        error_de(cuerpo(vec![linea("1", "1000000000000000")])),
        ErrorDominio::FueraDeRango { .. }
    ));
    assert!(matches!(
        error_de(cuerpo(vec![linea("1", "0.0000001")])),
        ErrorDominio::FueraDeRango { .. }
    ));

    let mut l = linea("1", "100");
    l.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Descuento, "100.01", None));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::DescuentoMayorQueBase { .. }
    ));

    let mut l = linea("1", "100");
    l.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Descuento, "50", Some("40")));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::DescuentoMayorQueBase { .. }
    ));

    let mut l = linea("1", "100");
    l.impuestos.push(iva("100.01"));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::PorcentajeFueraDeRango { .. }
    ));

    let mut l = linea("1", "100");
    l.descuentos_cargos.push(DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: Some(CodigoDescuentoCargo::RecargoCondicionado),
        motivo: None,
        valor: ValorDescuentoCargo::Fijo {
            valor: d("1"),
            base: None,
        },
    });
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::CodigoDescuentoCargoIncoherente { .. }
    ));

    for t in [Tributo::Ibua, Tributo::Icui, Tributo::Inpp] {
        let mut l = linea("1", "100");
        l.impuestos.push(pct(t, "10"));
        assert_eq!(
            error_de(cuerpo(vec![l])),
            ErrorDominio::TributoNoSoportado {
                ubicacion: Ubicacion::Linea(1),
                tributo: t
            }
        );
    }
    let mut l = linea("1", "100");
    l.impuestos.push(Impuesto {
        tributo: Tributo::Icl,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("200"),
        },
        base_gravable: None,
    });
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::TributoNoSoportado {
            tributo: Tributo::Icl,
            ..
        }
    ));

    let mut l = linea("1", "100");
    l.impuestos.push(pct(Tributo::ReteRenta, "2.5"));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::TributoEnGrupoIncorrecto { .. }
    ));

    let mut l = linea("1", "100");
    l.impuestos.push(iva("19"));
    l.impuestos.push(iva("5"));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::TributoRepetido {
            tributo: Tributo::Iva,
            ..
        }
    ));

    let mut l = linea("1", "100");
    l.impuestos.push(pct(Tributo::IncBolsas, "10"));
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::TarifaIncompatible { .. }
    ));
    let mut l = linea("1", "100");
    l.impuestos.push(Impuesto {
        tributo: Tributo::Iva,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("1"),
        },
        base_gravable: None,
    });
    assert!(matches!(
        error_de(cuerpo(vec![l])),
        ErrorDominio::TarifaIncompatible { .. }
    ));

    let mut c = cuerpo(vec![linea("1", "100")]);
    c.retenciones.push(Retencion {
        tributo: Tributo::Iva,
        porcentaje: d("19"),
        base: d("100"),
    });
    assert!(matches!(
        error_de(c),
        ErrorDominio::TributoEnGrupoIncorrecto { .. }
    ));

    let mut c = cuerpo(vec![linea("1", "100")]);
    c.anticipos.push(Anticipo {
        valor: d("-1"),
        fecha: None,
    });
    assert!(matches!(error_de(c), ErrorDominio::MontoNegativo { .. }));

    let mut c = cuerpo(vec![linea("1", "1")]);
    c.redondeo = d("-1.01");
    assert!(matches!(
        error_de(c),
        ErrorDominio::MontoNegativo {
            campo: "PayableAmount",
            ..
        }
    ));

    // El cargo de línea no tiene tope, pero el descuento global sí.
    let mut c = cuerpo(vec![linea("1", "100")]);
    c.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Descuento, "100.01", None));
    assert!(matches!(
        error_de(c),
        ErrorDominio::DescuentoMayorQueBase {
            ubicacion: Ubicacion::Documento,
            ..
        }
    ));
}

/// Caso encontrado por proptest: un descuento del 100 % sobre una base con 3
/// decimales redondea por encima de la base (1414580942.316 -> .32) y no debe
/// rechazarse; la línea queda en 0.00 (nunca "-0.00").
#[test]
fn descuento_del_cien_por_ciento_con_base_de_tres_decimales() {
    let mut l = linea("1", "1414580942.316");
    l.descuentos_cargos.push(DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: None,
        motivo: None,
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d("100"),
            base: None,
        },
    });
    let doc = calcular(cuerpo(vec![l])).unwrap();
    assert_eq!(
        doc.totales().lineas()[0].descuentos_cargos()[0],
        d("1414580942.32")
    );
    assert_eq!(doc.totales().lineas()[0].valor().to_string(), "0.00");
    assert!(validar_totales(&decl(&doc)).is_ok());
}

/// Documento válido para alterar sus totales en las pruebas de holgura.
fn documento_base() -> Documento {
    let mut l = linea("1", "1000000");
    l.impuestos.push(iva("19"));
    let mut b = linea("2", "0");
    b.muestra_gratis = Some(MuestraGratis {
        tipo: TipoPrecioReferencia::OtroValor,
        valor: d("2"),
    });
    b.impuestos.push(Impuesto {
        tributo: Tributo::IncBolsas,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("30"),
        },
        base_gravable: None,
    });
    let mut c = cuerpo(vec![l, b]);
    c.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Descuento, "1000", None));
    c.descuentos_cargos
        .push(fijo(ClaseDescuentoCargo::Cargo, "500", None));
    calcular(c).unwrap()
}

fn reglas(doc: &DocumentoDeclarado) -> Vec<Regla> {
    validar_totales(doc)
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.regla)
        .collect()
}

/// Acceso mutable a un total declarado.
type Campo = fn(&mut fe_domain::TotalesDeclarados) -> &mut Decimal;

#[test]
fn holgura_de_dos_pesos_en_totales() {
    let base = decl(&documento_base());
    assert!(validar_totales(&base).is_ok());

    let mut doc = base.clone();
    doc.totales.total_a_pagar += d("2.00");
    assert!(validar_totales(&doc).is_ok(), "±2.00 se tolera");
    doc.totales.total_a_pagar += d("0.01");
    assert_eq!(reglas(&doc), vec![Regla::Fau14]);

    let campos: [(Campo, Vec<Regla>); 5] = [
        (|t| &mut t.valor_bruto, vec![Regla::Fau02, Regla::Fau06]),
        (|t| &mut t.base_imponible, vec![Regla::Fau04]),
        (
            |t| &mut t.total_con_impuestos,
            vec![Regla::Fau06, Regla::Fau14],
        ),
        (
            |t| &mut t.total_descuentos,
            vec![Regla::Fau08, Regla::Fau14],
        ),
        (|t| &mut t.total_cargos, vec![Regla::Fau10, Regla::Fau14]),
    ];
    for (campo, esperadas) in campos {
        let mut doc = base.clone();
        *campo(&mut doc.totales) -= d("2.01");
        assert_eq!(reglas(&doc), esperadas);
        let mut doc = base.clone();
        *campo(&mut doc.totales) -= d("2.00");
        assert!(validar_totales(&doc).is_ok());
    }

    let mut doc = base.clone();
    doc.totales.lineas[0].valor += d("2.01");
    let r = reglas(&doc);
    assert!(
        r.contains(&Regla::Fav06) && r.contains(&Regla::Fau02),
        "{r:?}"
    );
}

#[test]
fn holgura_de_cinco_pesos_en_iva() {
    let base = decl(&documento_base());
    let mut doc = base.clone();
    doc.totales.lineas[0].impuestos[0].valor += d("5.00");
    let r = reglas(&doc);
    assert!(!r.contains(&Regla::Fax07), "IVA tolera ±5.00: {r:?}");
    doc.totales.lineas[0].impuestos[0].valor += d("0.01");
    assert!(reglas(&doc).contains(&Regla::Fax07));

    // Subtotal de cabecera de IVA con +5.00: FAS07 y FAS02 lo toleran (§5.2.1.2);
    // la suma contra las líneas (regla propia, ±2.00) no.
    let mut doc = base.clone();
    doc.totales.impuestos[0].subtotales[0].valor += d("5.00");
    let r = reglas(&doc);
    assert!(!r.contains(&Regla::Fas07));
    assert!(!r.contains(&Regla::Fas02));
    assert!(r.contains(&Regla::SubtotalesDeLinea));
    doc.totales.impuestos[0].subtotales[0].valor += d("0.01");
    let r = reglas(&doc);
    assert!(
        r.contains(&Regla::Fas02) && r.contains(&Regla::Fas07),
        "{r:?}"
    );

    // FAS02 de un tributo que no es IVA: ±2.00.
    let mut doc = base.clone();
    let bolsas = doc
        .totales
        .impuestos
        .iter_mut()
        .find(|t| t.tributo == Tributo::IncBolsas)
        .unwrap();
    bolsas.valor += d("2.01");
    assert!(reglas(&doc).contains(&Regla::Fas02));

    // El nominal (INC bolsas) solo tolera ±2.00.
    let mut doc = base.clone();
    doc.totales.lineas[1].impuestos[0].valor += d("2.01");
    assert!(reglas(&doc).contains(&Regla::Fax07));
}

#[test]
fn muestra_gratis_sin_holgura_y_fas01() {
    let base = decl(&documento_base());
    let mut doc = base.clone();
    doc.totales.lineas[1].valor = d("0.01");
    assert!(reglas(&doc).contains(&Regla::Fav06));

    // Tributo de línea sin TaxTotal de cabecera.
    let mut doc = base.clone();
    doc.totales
        .impuestos
        .retain(|t| t.tributo != Tributo::IncBolsas);
    assert!(reglas(&doc).contains(&Regla::Fas01));

    // INC de cabecera sin línea.
    let mut doc = base.clone();
    doc.totales
        .impuestos
        .push(fe_domain::TotalTributoDeclarado {
            tributo: Tributo::Inc,
            valor: d("0"),
            subtotales: vec![],
        });
    assert_eq!(reglas(&doc), vec![Regla::Fas01]);

    // ICA de cabecera sin línea: FAS01b solo lo exige para IVA e INC.
    let mut doc = base.clone();
    doc.totales
        .impuestos
        .push(fe_domain::TotalTributoDeclarado {
            tributo: Tributo::Ica,
            valor: d("0"),
            subtotales: vec![],
        });
    assert!(validar_totales(&doc).is_ok());
}

#[test]
fn estructura_y_negativos() {
    let base = decl(&documento_base());
    let mut doc = base.clone();
    doc.totales.lineas.pop();
    assert_eq!(reglas(&doc), vec![Regla::Estructura]);

    let mut doc = base.clone();
    doc.totales.total_anticipos = d("-1");
    assert_eq!(reglas(&doc), vec![Regla::MontoNegativo]);

    let e = validar_totales(&doc).unwrap_err();
    assert!(e[0].to_string().starts_with("FE-NEGATIVO"));
}

/// FAU04 toma el primer impuesto de la línea; `calcular` los ordena:
/// porcentuales de mayor a menor base y nominales al final.
#[test]
fn orden_canonico_y_fau04_con_el_primer_impuesto() {
    let mut l = linea("2", "1000");
    l.impuestos.push(Impuesto {
        tributo: Tributo::IncBolsas,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("30"),
        },
        base_gravable: None,
    });
    l.impuestos.push(pct(Tributo::Ica, "9.66"));
    l.impuestos.push(Impuesto {
        tributo: Tributo::Iva,
        tarifa: Tarifa::Porcentaje(d("19")),
        base_gravable: Some(d("2500")),
    });
    let doc = calcular(cuerpo(vec![l])).unwrap();
    let orden: Vec<Tributo> = doc.cuerpo().lineas[0]
        .impuestos
        .iter()
        .map(|i| i.tributo)
        .collect();
    assert_eq!(orden, vec![Tributo::Iva, Tributo::Ica, Tributo::IncBolsas]);
    let calc: Vec<Tributo> = doc.totales().lineas()[0]
        .impuestos()
        .iter()
        .map(|s| s.tributo())
        .collect();
    assert_eq!(calc, orden, "totales alineados con el cuerpo");
    assert_eq!(doc.totales().base_imponible(), d("2500.00"));
    assert!(validar_totales(&decl(&doc)).is_ok());

    // Empate de base: desempata el código de tributo (IVA 01 antes que INC 04).
    let mut l = linea("1", "100");
    l.impuestos.push(pct(Tributo::Inc, "8"));
    l.impuestos.push(iva("19"));
    let doc = calcular(cuerpo(vec![l])).unwrap();
    assert_eq!(doc.cuerpo().lineas[0].impuestos[0].tributo, Tributo::Iva);

    // XML ajeno con el nominal primero: según TaxTotal[1] la línea no aporta,
    // así que un TaxExclusiveAmount con la base del IVA incumple FAU04.
    let mut l = linea("2", "1000");
    l.impuestos.push(Impuesto {
        tributo: Tributo::IncBolsas,
        tarifa: Tarifa::Nominal {
            valor_unitario: d("30"),
        },
        base_gravable: None,
    });
    l.impuestos.push(iva("19"));
    let mut ajeno = decl(&calcular(cuerpo(vec![l])).unwrap());
    ajeno.cuerpo.lineas[0].impuestos.reverse();
    ajeno.totales.lineas[0].impuestos.reverse();
    assert_eq!(reglas(&ajeno), vec![Regla::Fau04]);
    ajeno.totales.base_imponible = d("0");
    assert!(validar_totales(&ajeno).is_ok());
}

#[test]
fn redondeo_acotado_a_dos_pesos() {
    for r in ["2.00", "-2.00", "1.99"] {
        let mut c = cuerpo(vec![linea("1", "100")]);
        c.redondeo = d(r);
        assert!(calcular(c).is_ok(), "{r}");
    }
    for r in ["2.01", "-2.01"] {
        let mut c = cuerpo(vec![linea("1", "100")]);
        c.redondeo = d(r);
        assert_eq!(
            calcular(c),
            Err(ErrorDominio::RedondeoExcesivo { valor: d(r) })
        );
    }
}

#[test]
fn ica_con_maximo_dos_decimales() {
    let mut l = linea("1", "100");
    l.impuestos.push(pct(Tributo::Ica, "9.66"));
    assert!(calcular(cuerpo(vec![l])).is_ok());
    let mut l = linea("1", "100");
    l.impuestos.push(pct(Tributo::Ica, "9.665"));
    assert!(matches!(
        calcular(cuerpo(vec![l])),
        Err(ErrorDominio::TarifaConDemasiadosDecimales {
            tributo: Tributo::Ica,
            ..
        })
    ));
    let mut c = cuerpo(vec![linea("1", "100")]);
    c.retenciones.push(Retencion {
        tributo: Tributo::ReteIca,
        porcentaje: d("4.141"),
        base: d("100"),
    });
    assert!(matches!(
        calcular(c),
        Err(ErrorDominio::TarifaConDemasiadosDecimales {
            tributo: Tributo::ReteIca,
            ..
        })
    ));
    // El IVA sí admite hasta 6 decimales.
    let mut l = linea("1", "100");
    l.impuestos.push(iva("19.123456"));
    assert!(calcular(cuerpo(vec![l])).is_ok());
}

#[test]
fn deserializar_recalcula_y_rechaza_totales_manipulados() {
    let doc = documento_base();
    let json = serde_json::to_string(&doc).unwrap();
    let leido: fe_domain::Documento = serde_json::from_str(&json).unwrap();
    assert_eq!(leido, doc);

    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v["totales"]["total_a_pagar"] = serde_json::Value::String("1.00".into());
    let e = serde_json::from_value::<fe_domain::Documento>(v.clone()).unwrap_err();
    assert!(e.to_string().contains("no coinciden"), "{e}");

    // Sin totales: se calculan.
    v.as_object_mut().unwrap().remove("totales");
    let sin: fe_domain::Documento = serde_json::from_value(v).unwrap();
    assert_eq!(sin.totales().total_a_pagar(), doc.totales().total_a_pagar());

    // Un cuerpo inválido no se deserializa aunque traiga totales.
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v["cuerpo"]["lineas"][0]["cantidad"] = serde_json::Value::String("0".into());
    assert!(serde_json::from_value::<fe_domain::Documento>(v).is_err());
}
