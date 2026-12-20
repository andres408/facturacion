//! Logs del worker sin PII, secretos ni XML durante el flujo completo
//! (binario propio: el suscriptor global de `tracing` no compite con
//! otras pruebas).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::{Arc, Mutex};

use comun::*;
use fe_store::EstadoDocumento;
use fe_worker::procesar::Fallas;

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
async fn logs_sin_pii_ni_xml() {
    let buffer = Buffer::default();
    let escritor = buffer.clone();
    let sub = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || escritor.clone())
        .finish();
    tracing::subscriber::set_global_default(sub).unwrap();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    // Con un correo fallido de por medio (también se registra el error).
    en.smtp.caer(true);
    let (id, cufe) = en.emitir("l-1", "10.00", true).await;
    let w = en.worker("w-logs", Arc::new(Fallas::default()));
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    let smtp = &en.smtp;
    en.esperar(
        std::time::Duration::from_secs(20),
        "rechazo SMTP",
        || async move { smtp.rechazos() >= 1 },
    )
    .await;
    en.smtp.caer(false);
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    w.detener().await;

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("documento aceptado por la DIAN"), "{logs}");
    assert!(logs.contains("correo al adquirente enviado"), "{logs}");
    assert!(logs.contains(&cufe));
    for prohibido in [
        NOMBRE_ADQ,
        CORREO_ADQ,
        CEDULA_ADQ,
        TOKEN,
        PIN,
        CLAVE_TECNICA,
        SMTP_USUARIO,
        SMTP_CLAVE,
        "<Invoice",
        "<AttachedDocument",
        "<ApplicationResponse",
        "CDATA",
    ] {
        assert!(!logs.contains(prohibido), "el log contiene {prohibido:?}");
    }
}
