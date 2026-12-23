//! Logs del worker sin PII, secretos ni XML durante el flujo completo
//! (binario propio: el suscriptor global de `tracing` no compite con
//! otras pruebas).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::{Arc, Mutex};

use comun::*;
use fe_store::EstadoDocumento;
use fe_worker::procesar::Fallas;

/// Persona ficticia que firma el acuse (no debe salir en los logs).
const PERSONA_DOC: &str = "1020304050";
const PERSONA_NOMBRE: &str = "Wenceslao";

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

    // Buzón y un evento RADIAN (030): tampoco dejan PII ni XML en los logs.
    let (ad, cufe_proveedor) = comun::radian::attached_proveedor(&en, "FP901").await;
    let r = en
        .post_bytes("/v1/recepcion", "l-r", "application/xml", ad)
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let rid = r.json()["id"].as_str().unwrap().to_owned();
    let mut validado = false;
    for _ in 0..400 {
        if en.get(&format!("/v1/recepcion/{rid}")).await.json()["estado"] == "validado" {
            validado = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(validado);
    let r = en
        .post(
            &format!("/v1/recepcion/{rid}/eventos"),
            "l-e",
            &serde_json::json!({"tipo": "030", "persona": {
                "tipo_documento": "13", "numero": PERSONA_DOC,
                "nombres": PERSONA_NOMBRE, "apellidos": "Ficticia"}}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let sim = &en.sim;
    let cp = cufe_proveedor.clone();
    en.esperar(std::time::Duration::from_secs(20), "030 aceptado", || {
        let cp = cp.clone();
        async move { sim.eventos_de(&cp) == vec!["030"] }
    })
    .await;
    w.detener().await;

    let logs = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("documento aceptado por la DIAN"), "{logs}");
    assert!(logs.contains("correo al adquirente enviado"), "{logs}");
    assert!(logs.contains(&cufe));
    assert!(logs.contains("documento recibido en el buzón"), "{logs}");
    assert!(
        logs.contains("evento RADIAN aceptado por la DIAN"),
        "{logs}"
    );
    assert!(logs.contains(&cufe_proveedor));
    for prohibido in [
        NOMBRE_ADQ,
        CORREO_ADQ,
        CEDULA_ADQ,
        TOKEN,
        PIN,
        CLAVE_TECNICA,
        SMTP_USUARIO,
        SMTP_CLAVE,
        comun::radian::NOMBRE_PROVEEDOR,
        PERSONA_DOC,
        PERSONA_NOMBRE,
        "<Invoice",
        "<AttachedDocument",
        "<ApplicationResponse",
        "CDATA",
    ] {
        assert!(!logs.contains(prohibido), "el log contiene {prohibido:?}");
    }
}
