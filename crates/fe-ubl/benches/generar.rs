//! Benchmark: generar el XML + CUFE de una factura de 50 líneas.
//! Meta de la Fase 2: p99 < 5 ms. Fuera del CI:
//!
//!   cargo bench -p fe-ubl --bench generar
//!
//! Los secretos son ficticios.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod comun;

use std::hint::black_box;
use std::time::{Duration, Instant};

use comun::{contexto, factura};
use criterion::{Criterion, criterion_group, criterion_main};
use fe_crypto::{ClaveTecnica, PinSoftware};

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
