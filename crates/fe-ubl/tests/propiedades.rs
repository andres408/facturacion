//! Propiedades: para documentos aleatorios, el XML generado está bien
//! formado, sus totales son los del cálculo y `cbc:UUID` coincide con el
//! CUFE/CUDE recalculado desde el propio XML, y el XML ya está en forma
//! canónica C14N 1.0.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod comun;

use comun::*;
use fe_domain::catalogos::*;
use fe_domain::{
    ClaseDescuentoCargo, Cuerpo, DescuentoCargo, Factura, Impuesto, Linea, NotaCredito, NotaDebito,
    Tarifa, ValorDescuentoCargo,
};
use fe_ubl::leer::leer;
use fe_ubl::{SecretoCufe, verificar_cufe};
use proptest::prelude::*;
use rust_decimal::Decimal;

fn monto(max: i64, escala: u32) -> impl Strategy<Value = Decimal> {
    (0..max).prop_map(move |v| Decimal::new(v, escala))
}

fn impuestos() -> impl Strategy<Value = Vec<Impuesto>> {
    let iva = prop_oneof![Just("0"), Just("5"), Just("19")].prop_map(|p| imp(Tributo::Iva, p));
    let inc = prop_oneof![Just("4"), Just("8"), Just("16")].prop_map(|p| imp(Tributo::Inc, p));
    let ica = Just(imp(Tributo::Ica, "9.66"));
    (
        proptest::option::of(iva),
        proptest::option::of(inc),
        proptest::option::of(ica),
    )
        .prop_map(|(a, b, c)| [a, b, c].into_iter().flatten().collect())
}

/// Texto con caracteres que hay que escapar.
fn texto() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 ñÑáéíóú<>&\"'#.,;:-]{1,40}".prop_filter("no vacío", |s| !s.trim().is_empty())
}

fn linea_aleatoria() -> impl Strategy<Value = Linea> {
    (
        texto(),
        monto(100_000, 2).prop_map(|c| c + Decimal::ONE),
        monto(1_000_000_000, 2),
        impuestos(),
        proptest::option::of(0u32..30),
    )
        .prop_map(|(desc, cantidad, precio, impuestos, descuento)| Linea {
            descripcion: desc,
            cantidad,
            unidad: UnidadMedida::UNIDAD,
            precio_unitario: precio,
            descuentos_cargos: descuento
                .map(|p| DescuentoCargo {
                    clase: ClaseDescuentoCargo::Descuento,
                    codigo: None,
                    motivo: None,
                    valor: ValorDescuentoCargo::Porcentaje {
                        porcentaje: Decimal::from(p),
                        base: None,
                    },
                })
                .into_iter()
                .collect(),
            impuestos,
            muestra_gratis: None,
        })
}

fn cuerpo() -> impl Strategy<Value = Cuerpo> {
    (
        proptest::collection::vec(linea_aleatoria(), 1..8),
        proptest::option::of(0u32..10),
        proptest::option::of(monto(1_000_000, 2)),
    )
        .prop_map(|(lineas, desc, cargo)| {
            let mut globales = Vec::new();
            if let Some(p) = desc {
                globales.push(descuento(&p.to_string()));
            }
            if let Some(c) = cargo {
                globales.push(DescuentoCargo {
                    clase: ClaseDescuentoCargo::Cargo,
                    codigo: None,
                    motivo: None,
                    valor: ValorDescuentoCargo::Fijo {
                        valor: c,
                        base: None,
                    },
                });
            }
            Cuerpo {
                lineas,
                descuentos_cargos: globales,
                ..Cuerpo::default()
            }
        })
}

fn comprobar(m: &Muestra) -> Result<(), TestCaseError> {
    // El dominio puede rechazar combinaciones (p. ej. descuento > base); eso
    // se descarta en la construcción. Aquí todo documento válido debe generar.
    let x = m
        .generar()
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
    let s = std::str::from_utf8(x.xml()).unwrap();
    let raiz = leer(s).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let dif = diferencias(&raiz, m.documento());
    prop_assert!(dif.is_empty(), "{dif:#?}");
    let (c, p) = (clave(), pin());
    let secreto = if m.usa_clave() {
        SecretoCufe::ClaveTecnica(&c)
    } else {
        SecretoCufe::Pin(&p)
    };
    let cufe = verificar_cufe(s, secreto).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(&cufe, x.cufe());
    // Forma canónica: C14N(xml) = xml sin la declaración (la firma calcula el
    // digest sobre los bytes).
    let canonico =
        fe_crypto::c14n::c14n(x.xml()).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert!(
        canonico.as_slice() == sin_declaracion(x.xml()),
        "el XML generado no es canónico"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn factura_bien_formada_y_cufe(c in cuerpo(), n in 990_000_000u64..995_000_000, adq in any::<bool>()) {
        let adquirente = if adq { juridica() } else { natural() };
        let Ok(f) = Factura::nueva(
            encabezado(&format!("SETP{n}"), adquirente),
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            None,
            c,
        ) else {
            return Err(TestCaseError::reject("rechazado por el dominio"));
        };
        comprobar(&Muestra::Factura(f, contexto()))?;
    }

    #[test]
    fn notas_bien_formadas_y_cude(c in cuerpo(), credito in any::<bool>(), con_ref in any::<bool>()) {
        let ctx = contexto_con_periodo();
        let m = if credito {
            let Ok(n) = NotaCredito::nueva(
                encabezado("NC7", juridica()),
                if con_ref { TipoOperacionNotaCredito::ConReferencia } else { TipoOperacionNotaCredito::SinReferencia },
                ConceptoNotaCredito::AjustePrecio,
                con_ref.then(referencia),
                c,
            ) else {
                return Err(TestCaseError::reject("rechazado por el dominio"));
            };
            Muestra::NotaCredito(n, ctx)
        } else {
            let Ok(n) = NotaDebito::nueva(
                encabezado("ND7", natural()),
                if con_ref { TipoOperacionNotaDebito::ConReferencia } else { TipoOperacionNotaDebito::SinReferencia },
                ConceptoNotaDebito::GastosPorCobrar,
                con_ref.then(referencia),
                c,
            ) else {
                return Err(TestCaseError::reject("rechazado por el dominio"));
            };
            Muestra::NotaDebito(n, ctx)
        };
        comprobar(&m)?;
    }
}

/// Las tarifas nominales también pasan por el generador.
#[test]
fn tarifa_nominal() {
    let l = Linea {
        impuestos: vec![Impuesto {
            tributo: Tributo::IncBolsas,
            tarifa: Tarifa::Nominal {
                valor_unitario: d("66"),
            },
            base_gravable: None,
        }],
        ..linea("Bolsa", "7", "50", vec![])
    };
    let f = Factura::nueva(
        encabezado("SETP990000123", natural()),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![l],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    comprobar(&Muestra::Factura(f, contexto())).unwrap();
}
