//! Logs sin PII ni secretos durante una emisión real (binario propio: el
//! suscriptor de `tracing` capturado no compite con otras pruebas del
//! mismo proceso por el caché de interés de los callsites).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod comun;

use std::sync::{Arc, Mutex};

use comun::*;
use fe_store::ClaseDocumento;
use fe_store::pruebas::{bd, nit_aleatorio};

fn cuerpo(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// Escritor de logs en memoria.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buffer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn logs_sin_pii_ni_secretos() {
    let Some(b) = bd().await else { return };
    let buffer = Buffer::default();
    let escritor = buffer.clone();
    let sub = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || escritor.clone())
        .finish();
    tracing::subscriber::set_global_default(sub).unwrap();

    let nit_a = nit_aleatorio();
    let nit_b = nit_aleatorio();
    let e = b
        .emisor(&nit_a, serde_json::to_value(emisor(&nit_a)).unwrap())
        .await;
    b.rango(e, ClaseDocumento::Factura, "SETP", 990_000_000, 990_000_100)
        .await;
    let (a, _) = app(servicios(
        b.api.clone(),
        almacen_memoria(),
        claves(&nit_a, &nit_b),
    ));
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("log-1"),
            &cuerpo(&factura_json("10.00")),
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 201);
    let id = r.json()["id"].as_str().unwrap().to_owned();
    llamar(&a, get(&format!("/v1/documentos/{id}/xml"), Some(TOKEN_A))).await;
    llamar(
        &a,
        post(
            "/v1/facturas",
            Some("fe_token_invalido_000000000000000000"),
            Some("x"),
            b"{}",
        ),
    )
    .await;

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("documento emitido"), "{logs}");
    assert!(logs.contains(r.json()["cufe"].as_str().unwrap()));
    for prohibido in [
        NOMBRE_ADQ,
        CORREO_ADQ,
        CEDULA_ADQ,
        TOKEN_A,
        PIN,
        CLAVE_TECNICA,
        "<Invoice",
    ] {
        assert!(!logs.contains(prohibido), "el log contiene {prohibido:?}");
    }
}
