//! Propiedades de los totales con `proptest`: para documentos aleatorios
//! válidos, el cálculo siempre cuadra exacto y nunca da montos negativos.

use fe_domain::DocumentoDeclarado;
use fe_domain::catalogos::{TipoPrecioReferencia, Tributo, UnidadMedida};
use fe_domain::{
    Anticipo, ClaseDescuentoCargo, Cuerpo, DescuentoCargo, Impuesto, Linea, MuestraGratis,
    Retencion, Tarifa, ValorDescuentoCargo, calcular, validar_totales,
};
use proptest::prelude::*;
use rust_decimal::Decimal;

/// Decimal en `[0, max_entero]` con hasta `escala` decimales.
fn decimal(max_entero: i64, escala: u32) -> impl Strategy<Value = Decimal> {
    let factor = 10_i64.pow(escala);
    (0..=max_entero.saturating_mul(factor)).prop_map(move |m| Decimal::new(m, escala))
}

fn escala() -> impl Strategy<Value = u32> {
    0_u32..=6
}

fn impuesto() -> impl Strategy<Value = Impuesto> {
    prop_oneof![
        prop_oneof![Just("0"), Just("5"), Just("16"), Just("19")].prop_map(|p| Impuesto {
            tributo: Tributo::Iva,
            tarifa: Tarifa::Porcentaje(p.parse().unwrap_or_default()),
            base_gravable: None,
        }),
        prop_oneof![Just("2"), Just("4"), Just("8"), Just("16")].prop_map(|p| Impuesto {
            tributo: Tributo::Inc,
            tarifa: Tarifa::Porcentaje(p.parse().unwrap_or_default()),
            base_gravable: None,
        }),
        decimal(15, 2).prop_map(|p| Impuesto {
            tributo: Tributo::Ica,
            tarifa: Tarifa::Porcentaje(p),
            base_gravable: None,
        }),
        decimal(100, 2).prop_map(|v| Impuesto {
            tributo: Tributo::IncBolsas,
            tarifa: Tarifa::Nominal { valor_unitario: v },
            base_gravable: None,
        }),
    ]
}

fn linea() -> impl Strategy<Value = Linea> {
    (
        escala()
            .prop_flat_map(|e| decimal(10_000, e))
            .prop_filter("cantidad > 0", |c| !c.is_zero()),
        escala().prop_flat_map(|e| decimal(50_000_000, e)),
        proptest::collection::vec(impuesto(), 0..4),
        proptest::collection::vec((any::<bool>(), 0_u32..=100, any::<bool>()), 0..3),
        proptest::option::weighted(0.15, decimal(5_000_000, 2)),
    )
        .prop_map(|(cantidad, precio, mut impuestos, dcs, muestra)| {
            // Un tributo a lo sumo una vez por línea.
            let mut vistos = Vec::new();
            impuestos.retain(|i| {
                let nuevo = !vistos.contains(&i.tributo);
                vistos.push(i.tributo);
                nuevo
            });
            let bruto = precio * cantidad;
            // A lo sumo un descuento (<= 100 % del bruto); el resto son cargos.
            let mut hay_descuento = false;
            let descuentos_cargos = dcs
                .into_iter()
                .map(|(es_cargo, p, fijo)| {
                    let es_cargo = es_cargo || hay_descuento;
                    hay_descuento |= !es_cargo;
                    let porcentaje = Decimal::from(p);
                    let valor = if fijo {
                        ValorDescuentoCargo::Fijo {
                            valor: (bruto * porcentaje / Decimal::ONE_HUNDRED).round_dp(2),
                            base: None,
                        }
                    } else {
                        ValorDescuentoCargo::Porcentaje {
                            porcentaje,
                            base: None,
                        }
                    };
                    let clase = if es_cargo {
                        ClaseDescuentoCargo::Cargo
                    } else {
                        ClaseDescuentoCargo::Descuento
                    };
                    DescuentoCargo {
                        clase,
                        codigo: None,
                        motivo: None,
                        valor,
                    }
                })
                .collect();
            Linea {
                descripcion: "artículo".into(),
                cantidad,
                unidad: UnidadMedida::UNIDAD,
                precio_unitario: if muestra.is_some() {
                    Decimal::ZERO
                } else {
                    precio
                },
                descuentos_cargos: if muestra.is_some() {
                    vec![]
                } else {
                    descuentos_cargos
                },
                impuestos,
                muestra_gratis: muestra.map(|valor| MuestraGratis {
                    tipo: TipoPrecioReferencia::ValorComercial,
                    valor,
                }),
            }
        })
}

fn cuerpo() -> impl Strategy<Value = Cuerpo> {
    (
        proptest::collection::vec(linea(), 1..12),
        0_u32..=100,
        0_u32..=50,
        proptest::collection::vec(decimal(1_000_000, 2), 0..3),
        proptest::option::of(decimal(10, 2)),
    )
        .prop_map(|(lineas, desc, cargo, anticipos, rete)| {
            let mut descuentos_cargos = Vec::new();
            if desc > 0 {
                descuentos_cargos.push(DescuentoCargo {
                    clase: ClaseDescuentoCargo::Descuento,
                    codigo: None,
                    motivo: None,
                    valor: ValorDescuentoCargo::Porcentaje {
                        porcentaje: Decimal::from(desc),
                        base: None,
                    },
                });
            }
            if cargo > 0 {
                descuentos_cargos.push(DescuentoCargo {
                    clase: ClaseDescuentoCargo::Cargo,
                    codigo: None,
                    motivo: None,
                    valor: ValorDescuentoCargo::Porcentaje {
                        porcentaje: Decimal::from(cargo),
                        base: None,
                    },
                });
            }
            Cuerpo {
                lineas,
                descuentos_cargos,
                retenciones: rete
                    .map(|p| {
                        vec![Retencion {
                            tributo: Tributo::ReteRenta,
                            porcentaje: p,
                            base: Decimal::from(1_000_000),
                        }]
                    })
                    .unwrap_or_default(),
                anticipos: anticipos
                    .into_iter()
                    .map(|valor| Anticipo { valor, fecha: None })
                    .collect(),
                redondeo: Decimal::ZERO,
            }
        })
}

fn dos_decimales(v: Decimal) -> bool {
    v.scale() == 2
}

proptest! {
    // Sin persistencia de fallos en archivos: los casos que fallen se
    // agregan como pruebas unitarias en tests/reglas.rs.
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn calculo_siempre_cuadra(c in cuerpo()) {
        let doc = calcular(c).map_err(|e| TestCaseError::fail(e.to_string()))?;
        // Copia con campos públicos (vía los getters) para recorrerla.
        let dd = DocumentoDeclarado::from(&doc);
        let t = &dd.totales;

        // validar_totales(calcular(doc)) siempre Ok.
        prop_assert_eq!(validar_totales(&dd), Ok(()));

        // Suma de líneas exacta (FAU02) y base imponible (FAU04).
        let suma: Decimal = t.lineas.iter().map(|l| l.valor).sum();
        prop_assert_eq!(t.valor_bruto, suma);
        let bases: Decimal = t.lineas.iter().map(|l| l.base_imponible).sum();
        prop_assert_eq!(t.base_imponible, bases);

        // Cabecera = Σ subtotales de línea, por tributo (FAS02).
        for tt in &t.impuestos {
            let de_lineas: Decimal = t.lineas.iter().flat_map(|l| &l.impuestos)
                .filter(|s| s.tributo == tt.tributo).map(|s| s.valor).sum();
            prop_assert_eq!(tt.valor, de_lineas);
            let subtotales: Decimal = tt.subtotales.iter().map(|s| s.valor).sum();
            prop_assert_eq!(tt.valor, subtotales);
        }

        // FAU06 y FAU14 exactos; anticipos y retenciones no intervienen.
        let impuestos: Decimal = t.impuestos.iter().map(|x| x.valor).sum();
        prop_assert_eq!(t.total_con_impuestos, t.valor_bruto + impuestos);
        prop_assert_eq!(t.total_a_pagar, t.total_con_impuestos - t.total_descuentos + t.total_cargos + t.redondeo);

        // Nunca negativos y siempre con 2 decimales.
        for v in [t.valor_bruto, t.base_imponible, t.total_con_impuestos, t.total_descuentos,
                  t.total_cargos, t.total_anticipos, t.total_a_pagar] {
            prop_assert!(!v.is_sign_negative() || v.is_zero(), "{}", v);
            prop_assert!(dos_decimales(v), "{}", v);
        }
        for l in &t.lineas {
            prop_assert!(!l.valor.is_sign_negative() || l.valor.is_zero());
            prop_assert!(dos_decimales(l.valor));
            for s in &l.impuestos {
                prop_assert!(!s.valor.is_sign_negative() || s.valor.is_zero());
                prop_assert!(dos_decimales(s.valor));
            }
        }
        // Muestras gratis: LineExtensionAmount = 0.
        for (l, tl) in dd.cuerpo.lineas.iter().zip(&t.lineas) {
            if l.muestra_gratis.is_some() {
                prop_assert!(tl.valor.is_zero());
            }
        }
    }

    #[test]
    fn calcular_es_determinista_y_serde_conserva_totales(c in cuerpo()) {
        let a = calcular(c.clone()).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let b = calcular(c).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(&a, &b);
        let json = serde_json::to_string(&a).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let c: fe_domain::Documento = serde_json::from_str(&json).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(a, c);
    }
}
