//! Benchmark: generar el XML + CUFE de una factura de 50 líneas.
//! Meta de la Fase 2: p99 < 5 ms. Fuera del CI:
//!
//!   cargo bench -p fe-ubl --bench generar
//!
//! Los secretos son ficticios.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::hint::black_box;
use std::str::FromStr;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use fe_crypto::{ClaveTecnica, PinSoftware};
use fe_domain::catalogos::*;
use fe_domain::{
    Cuerpo, Direccion, Encabezado, Factura, FechaHora, Identificacion, Impuesto, Linea, MedioPago,
    Tarifa, Tercero, calcular_dv,
};
use fe_ubl::{Ambiente, ContextoEmision, Numeracion};
use rust_decimal::Decimal;
use time::macros::{date, datetime};

fn d(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

fn nit(n: &str) -> Identificacion {
    Identificacion::nueva(TipoDocumentoIdentidad::Nit, n, calcular_dv(n)).unwrap()
}

fn tercero(n: &str) -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit(n),
        razon_social: "Empresa de prueba S.A.S.".into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![ResponsabilidadFiscal::GranContribuyente],
        direccion: Some(Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("11").ok(),
            municipio: Municipio::try_from("11001").ok(),
            linea: "Calle 1 # 2-3".into(),
            codigo_postal: None,
        }),
        correo: Some("correo@example.com".into()),
    }
}

fn factura() -> Factura {
    let lineas = (0..50)
        .map(|i| Linea {
            descripcion: format!("Producto número {i} & <variante>"),
            cantidad: d("3.5"),
            unidad: UnidadMedida::UNIDAD,
            precio_unitario: Decimal::new(1_234_567 + i, 2),
            descuentos_cargos: vec![],
            impuestos: if i % 3 == 0 {
                vec![Impuesto {
                    tributo: Tributo::Inc,
                    tarifa: Tarifa::Porcentaje(d("8")),
                    base_gravable: None,
                }]
            } else {
                vec![Impuesto {
                    tributo: Tributo::Iva,
                    tarifa: Tarifa::Porcentaje(d("19")),
                    base_gravable: None,
                }]
            },
            muestra_gratis: None,
        })
        .collect();
    Factura::nueva(
        Encabezado {
            numero: "SETP990000001".into(),
            emision: FechaHora::nueva(datetime!(2026-12-18 10:00:00 -5)).unwrap(),
            moneda: Moneda::COP,
            emisor: tercero("900373076"),
            adquirente: tercero("900108281"),
            medios_pago: vec![MedioPago {
                forma: FormaPago::Contado,
                medio: CodigoMedioPago::try_from("10").unwrap(),
                vencimiento: None,
            }],
            notas: vec![],
        },
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas,
            ..Cuerpo::default()
        },
    )
    .unwrap()
}

fn contexto() -> ContextoEmision {
    ContextoEmision {
        ambiente: Ambiente::Pruebas,
        software_id: "software-de-prueba".into(),
        proveedor: nit("900373076"),
        numeracion: Some(Numeracion {
            resolucion: "18760000001".into(),
            vigencia_desde: date!(2026 - 01 - 01),
            vigencia_hasta: date!(2027 - 12 - 31),
            prefijo: Some("SETP".into()),
            desde: 990_000_000,
            hasta: 995_000_000,
        }),
        periodo: None,
    }
}

fn bench(c: &mut Criterion) {
    let f = factura();
    let ctx = contexto();
    let clave = ClaveTecnica::nueva("clave-ficticia".into()).unwrap();
    let pin = PinSoftware::nuevo("00000".into()).unwrap();
    c.bench_function("factura_50_lineas_xml_cufe", |b| {
        b.iter(|| fe_ubl::generar_factura(black_box(&f), &ctx, &clave, &pin).unwrap());
    });

    // p99 de muestras individuales (criterion reporta medias por lote).
    let mut t: Vec<Duration> = (0..2_000)
        .map(|_| {
            let i = Instant::now();
            black_box(fe_ubl::generar_factura(&f, &ctx, &clave, &pin).unwrap());
            i.elapsed()
        })
        .collect();
    t.sort_unstable();
    let x = fe_ubl::generar_factura(&f, &ctx, &clave, &pin).unwrap();
    println!(
        "factura_50_lineas: {} bytes; p50 {:?}, p99 {:?}, máx {:?} (meta p99 < 5 ms)",
        x.xml().len(),
        t[t.len() / 2],
        t[t.len() * 99 / 100],
        t[t.len() - 1]
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
