//! Logs del cliente DIAN y del simulador sin XML ni secretos (binario
//! propio: el suscriptor de `tracing` de la prueba no compite con las demás
//! pruebas del simulador, que corren en paralelo y comparten callsites; con
//! un suscriptor por hilo la caché de interés de `tracing` podía perder
//! eventos de forma intermitente).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::{Arc, Mutex};

use comun::*;
use fe_dian::Ambiente;
use fe_dian::simulador::Escenario;
use secrecy::SecretString;

const ZIP: &str = "z09003730760002600000001.zip";

/// Escritor de logs en memoria.
#[derive(Clone, Default)]
struct Captura(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captura {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captura {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

#[test]
fn logs_sin_xml_ni_secretos() {
    let captura = Captura::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(captura.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let f = factura(990_000_110, Ambiente::Pruebas);
    let malo = alterar(&factura(990_000_111, Ambiente::Pruebas));
    let cufe = f.cufe().to_owned();
    tracing::subscriber::with_default(sub, || {
        rt.block_on(async {
            let sim = simulador().await;
            sim.fijar_escenario(Escenario {
                fallos_503: 1,
                ..Escenario::default()
            });
            let c = cliente(&sim);
            c.send_bill_sync(&f, ZIP).await.unwrap();
            let _ = c.send_bill_sync(&malo, ZIP).await;
            let id = SecretString::from(TEST_SET_ID);
            let _ = c
                .send_test_set_async(&[factura(990_000_112, Ambiente::Pruebas)], ZIP, &id)
                .await;
            let _ = c
                .get_numbering_range(NIT, NIT, &SecretString::from(SOFTWARE_ID))
                .await;
        });
    });
    let logs = String::from_utf8(captura.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains(&cufe), "el CUFE sí se registra");
    assert!(
        logs.contains("SendBillSync") && logs.contains("nit_emisor"),
        "{logs}"
    );
    assert!(logs.contains("900373076"), "el NIT emisor sí se registra");
    for prohibido in [
        "<Invoice",
        "<soap:Envelope",
        "<s:Envelope",
        "ds:Signature",
        "PD94bWwg", // "<?xml" en Base64
        "UEsDB",    // "PK\x03\x04" (ZIP) en Base64
        CLAVE,
        PIN_EN_LOG,
        TEST_SET_ID,
        SOFTWARE_ID,
        "Adquirente de Pruebas",
        "900108281",
    ] {
        assert!(
            !logs.contains(prohibido),
            "el log contiene {prohibido:?}:\n{logs}"
        );
    }
}

/// El PIN ficticio es "00000": se busca con un contexto para no chocar con
/// ceros de otros campos.
const PIN_EN_LOG: &str = "pin=00000";
