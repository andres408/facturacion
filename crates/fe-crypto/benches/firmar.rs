//! Benchmark de firma local (`--features pruebas`): RSA-2048 PKCS#1 v1.5 de
//! un `SignedInfo` y la firma XAdES completa de un documento de ~20 KiB
//! (digest de C14N + `SignedProperties` + `SignedInfo` + splice).
//!
//! Meta de la Fase 3: p99 < 10 ms para la firma XAdES local. Además de
//! criterion, imprime p50/p99 de 1000 firmas medidas una a una.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::xades::ModoDigest;
use fe_crypto::{OpcionesFirma, Signer, firmar_enveloped};
use time::macros::datetime;

fn documento() -> (Vec<u8>, usize) {
    let mut s = String::from(
        r#"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2" xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"><ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent></ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions><cbc:IssueDate>2026-12-18</cbc:IssueDate>"#,
    );
    for i in 0..400 {
        s.push_str(&format!(
            "<cbc:Note>Linea {i} con texto &amp; datos</cbc:Note>"
        ));
    }
    s.push_str("</Invoice>");
    let pos = s.find("<ext:ExtensionContent>").unwrap() + "<ext:ExtensionContent>".len();
    (s.into_bytes(), pos)
}

fn percentiles(mut v: Vec<Duration>) -> (Duration, Duration) {
    v.sort_unstable();
    let ultimo = v.len().saturating_sub(1);
    (v[ultimo / 2], v[ultimo * 99 / 100])
}

fn bench(c: &mut Criterion) {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    let (doc, pos) = documento();
    let instante = datetime!(2026-12-18 10:00:00 -5);
    let op = OpcionesFirma::en(instante);
    let op_bytes = OpcionesFirma {
        modo: ModoDigest::BytesCanonicos,
        ..OpcionesFirma::en(instante)
    };
    let fecha = Some(instante.date());

    c.bench_function("rsa2048_pkcs1_sha256", |b| {
        b.iter(|| f.firmar(b"<ds:SignedInfo/>").unwrap())
    });
    c.bench_function("xades_20kib_canonizar", |b| {
        b.iter(|| firmar_enveloped(&doc, pos, fecha, &f, &op).unwrap())
    });
    c.bench_function("xades_20kib_bytes_canonicos", |b| {
        b.iter(|| firmar_enveloped(&doc, pos, fecha, &f, &op_bytes).unwrap())
    });

    let mut muestras = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let t = Instant::now();
        firmar_enveloped(&doc, pos, fecha, &f, &op).unwrap();
        muestras.push(t.elapsed());
    }
    let (p50, p99) = percentiles(muestras);
    println!(
        "xades_20kib_canonizar (1000 firmas): p50 = {p50:?}, p99 = {p99:?} (meta p99 < 10 ms)"
    );
}

criterion_group!(benches, bench);
criterion_main!(benches);
