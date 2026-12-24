//! Factura de 50 líneas y contexto compartidos por los benchmarks
//! (secretos ficticios).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::str::FromStr;

use fe_domain::catalogos::*;
use fe_domain::{
    Cuerpo, Direccion, Encabezado, Factura, FechaHora, Identificacion, Impuesto, Linea, MedioPago,
    Tarifa, Tercero, calcular_dv,
};
use fe_ubl::{Ambiente, ContextoEmision, Numeracion};
use rust_decimal::Decimal;
use time::OffsetDateTime;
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

pub fn factura() -> Factura {
    factura_en(datetime!(2026-12-18 10:00:00 -5))
}

/// Factura de 50 líneas emitida en `emision` (-05:00).
pub fn factura_en(emision: OffsetDateTime) -> Factura {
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
            emision: FechaHora::nueva(emision).unwrap(),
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

pub fn contexto() -> ContextoEmision {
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
