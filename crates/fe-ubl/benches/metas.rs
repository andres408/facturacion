//! Metas de rendimiento de la sección «Rendimiento» de los requisitos,
//! medidas como **percentiles de muestras individuales** (criterion solo
//! reporta la media y su intervalo de confianza por lote):
//!
//! | Meta | Qué se mide | p99 |
//! | --- | --- | --- |
//! | `generar_xml_cufe` | factura de 50 líneas: totales ya calculados → XML UBL + CUFE, sin firma | < 5 ms |
//! | `firma_xades_local` | XAdES-EPES de esa misma factura con llave RSA-2048 local (PKI de prueba en memoria) | < 10 ms |
//!
//! Cada iteración se cronometra sola dentro de `iter_custom` y se guarda;
//! las del calentamiento de criterion se descartan. Al final se imprime
//! una línea `META` por meta (p50, p90, p99, máx. y n).
//!
//! ```text
//! cargo bench -p fe-ubl --bench metas                    # informe
//! FE_BENCH_CHECK=1 cargo bench -p fe-ubl --bench metas   # falla si no se cumple
//! ```
//!
//! **Modo `--check`** (`scripts/ci-local.sh bench --check` exporta
//! `FE_BENCH_CHECK=1`): falla si `p99 > meta × (1 − margen)`. El margen por
//! defecto es **20 %** (`FE_BENCH_MARGEN`, entero en por ciento): se exige esa holgura bajo
//! la meta para que una regresión se vea antes de romperla, y como colchón
//! frente al ruido de una máquina compartida. Con `FE_BENCH_MARGEN=0` se
//! compara contra la meta exacta.
//!
//! Los secretos son ficticios. Fuera del CI por defecto (ruidoso).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod comun;

use std::hint::black_box;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use comun::{contexto, factura};
use criterion::{Criterion, criterion_group};
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::xades::OpcionesFirma;
use fe_crypto::{ClaveTecnica, PinSoftware};
use time::macros::datetime;

/// Calentamiento de criterion (sus muestras se descartan).
const CALENTAMIENTO: Duration = Duration::from_secs(2);

/// Resultados de todas las metas (se revisan en `main`).
static RESULTADOS: Mutex<Vec<Resultado>> = Mutex::new(Vec::new());

#[derive(Debug, Clone)]
struct Resultado {
    nombre: &'static str,
    meta: Duration,
    p50: Duration,
    p90: Duration,
    p99: Duration,
    max: Duration,
    n: usize,
}

/// Percentil `p` (0-100) por el método del rango más cercano.
fn percentil(ordenadas: &[Duration], p: usize) -> Duration {
    if ordenadas.is_empty() {
        return Duration::ZERO;
    }
    let rango = (ordenadas.len() * p).div_ceil(100).max(1);
    ordenadas[rango.min(ordenadas.len()) - 1]
}

/// Corre `f` bajo criterion guardando cada iteración y registra sus
/// percentiles contra `meta`.
fn medir<T>(c: &mut Criterion, nombre: &'static str, meta: Duration, mut f: impl FnMut() -> T) {
    let mut muestras: Vec<(Instant, Duration)> = Vec::with_capacity(1 << 16);
    let inicio = Instant::now();
    c.bench_function(nombre, |b| {
        b.iter_custom(|iters| {
            let mut total = Duration::ZERO;
            for _ in 0..iters {
                let t = Instant::now();
                black_box(f());
                let e = t.elapsed();
                muestras.push((t, e));
                total += e;
            }
            total
        });
    });
    let mut v: Vec<Duration> = muestras
        .iter()
        .filter(|(t, _)| t.duration_since(inicio) >= CALENTAMIENTO)
        .map(|(_, e)| *e)
        .collect();
    v.sort_unstable();
    let r = Resultado {
        nombre,
        meta,
        p50: percentil(&v, 50),
        p90: percentil(&v, 90),
        p99: percentil(&v, 99),
        max: v.last().copied().unwrap_or_default(),
        n: v.len(),
    };
    RESULTADOS.lock().unwrap().push(r);
}

fn bench(c: &mut Criterion) {
    let f = factura();
    let ctx = contexto();
    let clave = ClaveTecnica::nueva("clave-ficticia".into()).unwrap();
    let pin = PinSoftware::nuevo("00000".into()).unwrap();
    medir(c, "generar_xml_cufe", Duration::from_millis(5), || {
        fe_ubl::generar_factura(&f, &ctx, &clave, &pin).unwrap()
    });

    // Firma de la misma factura (FAD09e: la fecha de firma es la de
    // emisión de la factura de prueba).
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let generado = fe_ubl::generar_factura(&f, &ctx, &clave, &pin).unwrap();
    let opciones = OpcionesFirma::en(datetime!(2026-12-18 10:00:05 -5));
    medir(c, "firma_xades_local", Duration::from_millis(10), || {
        generado.firmar(&firmador, &opciones).unwrap()
    });
}

/// Margen en por ciento (0-99; 20 por defecto).
fn margen() -> u32 {
    std::env::var("FE_BENCH_MARGEN")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|m| *m < 100)
        .unwrap_or(20)
}

fn revisar() -> bool {
    let check = std::env::var("FE_BENCH_CHECK").as_deref() == Ok("1");
    let margen = margen();
    let mut ok = true;
    for r in RESULTADOS.lock().unwrap().iter() {
        let limite = r.meta * (100 - margen) / 100;
        let cumple = r.n > 0 && r.p99 <= limite;
        ok &= cumple;
        println!(
            "META {} n={} p50={:?} p90={:?} p99={:?} max={:?} meta_p99<{:?} limite_check={:?} (margen {} %) -> {}",
            r.nombre,
            r.n,
            r.p50,
            r.p90,
            r.p99,
            r.max,
            r.meta,
            limite,
            margen,
            if cumple { "CUMPLE" } else { "NO CUMPLE" }
        );
    }
    !check || ok
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .warm_up_time(CALENTAMIENTO)
        .measurement_time(Duration::from_secs(8))
        .sample_size(100);
    targets = bench
}

fn main() {
    benches();
    Criterion::default().configure_from_args().final_summary();
    if !revisar() {
        eprintln!("FE_BENCH_CHECK=1: alguna meta no se cumple con el margen exigido");
        std::process::exit(1);
    }
}
