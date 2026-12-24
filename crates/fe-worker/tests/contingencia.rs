//! Contingencia tipo 03 de punta a punta (Fase 6B): activar → emitir 03 →
//! entrega de la factura de talonario (PDF, sin XML) → transmisión
//! retenida → restablecer → el worker transmite → aceptada → entrega
//! normal con el `AttachedDocument`. Además: alarma de plazo vencido y
//! activación automática por circuit breaker.
//!
//! Requiere el Postgres efímero de `scripts/ci-local.sh` (paso `postgres`);
//! sin él las pruebas se omiten (o fallan con `FE_PG_PRUEBAS_EXIGIR=1`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;
use std::time::Duration;

use comun::*;
use fe_dian::Metodo;
use fe_dian::simulador::Escenario;
use fe_dian::zip::{LimitesZip, desempaquetar};
use fe_store::EstadoDocumento;
use fe_store::entrega::{CanalEntrega, EstadoEntrega};
use fe_worker::procesar::Fallas;
use uuid::Uuid;

fn sin_fallas() -> Arc<Fallas> {
    Arc::new(Fallas::default())
}

async fn activar(en: &Entorno, llave: &str) {
    let r = en
        .post_operador(
            "/v1/contingencia",
            llave,
            &serde_json::json!({ "motivo": "falla-firmador" }),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
}

async fn restablecer(en: &Entorno, llave: &str) {
    let r = en
        .post_operador(
            "/v1/contingencia/restablecer",
            llave,
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        200,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
}

async fn emitir_03(en: &Entorno, llave: &str, correo: bool) -> (Uuid, String) {
    let r = en
        .post("/v1/facturas", llave, &factura_json("1000.00", correo))
        .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let j = r.json();
    assert_eq!(j["contingencia"]["transmision"], "retenida");
    (
        j["id"].as_str().unwrap().parse().unwrap(),
        j["numero"].as_str().unwrap().to_owned(),
    )
}

/// Espera a que el texto de métricas del worker contenga `linea`.
async fn esperar_metrica(en: &Entorno, w: &WorkerEnCurso, linea: &str) {
    let m = Arc::clone(&w.metricas);
    en.esperar(Duration::from_secs(15), linea, || {
        let m = Arc::clone(&m);
        async move { m.texto(None, None).contains(linea) }
    })
    .await;
}

#[tokio::test]
async fn contingencia_03_de_punta_a_punta() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    activar(&en, "act-1").await;
    let w = en.worker("w-1", sin_fallas());
    let (id1, n1) = emitir_03(&en, "c-1", true).await;
    let (id2, n2) = emitir_03(&en, "c-2", true).await;
    assert_eq!((n1.as_str(), n2.as_str()), ("CONT1", "CONT2"));
    // Repetir la emisión no consume otro número.
    let (id1b, _) = emitir_03(&en, "c-1", true).await;
    assert_eq!(id1b, id1);

    // Al adquirente le llega la factura de talonario: solo el PDF.
    en.esperar_correos(2).await;
    for (id, numero) in [(id1, &n1), (id2, &n2)] {
        let m = en
            .smtp
            .mensajes()
            .into_iter()
            .find(|m| {
                m.cabecera("Message-ID").as_deref()
                    == Some(format!("<{id}.contingencia@{DOMINIO}>").as_str())
            })
            .expect("correo del talonario");
        let asunto = m.cabecera("Subject").unwrap();
        assert!(asunto.contains(&format!(";{numero};03;")), "{asunto}");
        let (nombre, zip) = m.adjunto_zip().unwrap();
        assert_eq!(nombre, format!("talonario-{numero}.zip"));
        let entradas = desempaquetar(&zip, &LimitesZip::default()).unwrap();
        assert_eq!(entradas.len(), 1, "sin XML sin validar");
        assert_eq!(entradas[0].0, format!("talonario-{numero}.pdf"));
        let textos = fe_pdf::pruebas::textos(&entradas[0].1).join("\n");
        assert!(textos.contains("CONTINGENCIA FACTURADOR"), "{textos}");
        assert!(textos.contains("Factura de talonario expedida en contingencia"));
        assert!(!textos.contains("Documento validado por la DIAN"));
        let e = en
            .store()
            .entrega_en(CanalEntrega::Contingencia, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.estado, EstadoEntrega::Enviado);
    }
    // Nada se transmite mientras el periodo está abierto.
    esperar_metrica(&en, &w, "fe_contingencia_documentos{estado=\"retenido\"} 2").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 0);
    assert_eq!(en.documento(id1).await.estado, EstadoDocumento::Firmado);
    // El PDF validado aún no existe.
    let r = en.get(&format!("/v1/documentos/{id1}/pdf")).await;
    assert_eq!(r.estado.as_u16(), 409);

    // Restablecer: el worker libera y transmite; la DIAN (simulador) valida
    // la transcripción tipo 03 y llega la entrega normal.
    restablecer(&en, "res-1").await;
    en.esperar_estado(id1, EstadoDocumento::Aceptado).await;
    en.esperar_estado(id2, EstadoDocumento::Aceptado).await;
    en.esperar_correos(4).await;
    en.esperar_outbox_vacio(id1).await;
    en.esperar_outbox_vacio(id2).await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 2);
    for id in [id1, id2] {
        let e = en.store().entrega(id).await.unwrap().unwrap();
        assert_eq!(e.estado, EstadoEntrega::Enviado);
        assert_eq!(e.message_id, format!("<{id}@{DOMINIO}>"));
    }
    let r = en.get(&format!("/v1/documentos/{id1}/attached")).await;
    assert_eq!(r.estado.as_u16(), 200);
    esperar_metrica(&en, &w, "fe_contingencia_documentos{estado=\"en_plazo\"} 0").await;
    let t = w.metricas.texto(None, None);
    assert!(t.contains("fe_contingencia_periodos_abiertos 0"), "{t}");
    assert!(t.contains("fe_contingencia_documentos{estado=\"retenido\"} 0"));
    assert!(t.contains("fe_contingencia_documentos{estado=\"vencido\"} 0"));
    // Tras restablecer, una factura nueva vuelve al rango normal.
    let (id3, _) = en.emitir("n-1", "1000.00", false).await;
    assert!(en.documento(id3).await.numero.starts_with(PREFIJO));
    w.detener().await;
}

fn rechazar_todo(en: &Entorno) {
    en.sim.fijar_escenario(Escenario {
        regla_forzada: Some(("FAK61".into(), "Rechazo forzado de prueba".into())),
        ..Escenario::default()
    });
}

/// Una 03 rechazada se corrige y se vuelve a transcribir: documento nuevo,
/// mismo periodo ya restablecido, referencia al talonario original aunque la
/// segunda transcripción también se rechace, y sin repetir la entrega del
/// talonario.
#[tokio::test]
async fn transcripcion_rechazada_se_vuelve_a_transcribir() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    activar(&en, "act-r").await;
    let w = en.worker("w-r", sin_fallas());
    let (id1, n1) = emitir_03(&en, "r-1", true).await;
    en.esperar_correos(1).await;
    let ruta = |id: Uuid| format!("/v1/documentos/{id}/transcripcion");
    let buena = factura_json("1000.00", true);

    // Todavía sin rechazar.
    let r = en.post(&ruta(id1), "t-0", &buena).await;
    assert_eq!(r.estado.as_u16(), 409);
    assert_eq!(r.json()["codigo"], "no_transcribible");

    rechazar_todo(&en);
    restablecer(&en, "res-r").await;
    en.esperar_estado(id1, EstadoDocumento::Rechazado).await;
    esperar_metrica(
        &en,
        &w,
        "fe_contingencia_documentos{estado=\"rechazado\"} 1",
    )
    .await;

    // Otro total: no es la factura que se entregó. No consume número.
    let r = en
        .post(&ruta(id1), "t-1", &factura_json("2000.00", true))
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    assert_eq!(r.json()["codigo"], "transcripcion_distinta");
    // Documento inexistente.
    let r = en.post(&ruta(Uuid::new_v4()), "t-2", &buena).await;
    assert_eq!(r.estado.as_u16(), 404);

    // Dos peticiones a la vez: solo una transcripción.
    let (ra, rb) = (ruta(id1), ruta(id1));
    let (x, y) = tokio::join!(en.post(&ra, "t-3", &buena), en.post(&rb, "t-4", &buena));
    let (ok, ko, llave) = if x.estado.as_u16() == 201 {
        (x, y, "t-3")
    } else {
        (y, x, "t-4")
    };
    assert_eq!(
        ok.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&ok.cuerpo)
    );
    assert_eq!(ko.estado.as_u16(), 409);
    assert_eq!(ko.json()["codigo"], "ya_transcrita");
    let j = ok.json();
    let id2: Uuid = j["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(j["numero"], "CONT2", "las fallidas no consumen número");
    assert_eq!(j["contingencia"]["transmision"], "inmediata");
    assert_eq!(j["contingencia"]["reemplaza_id"], id1.to_string());
    // El reintento con la misma llave devuelve la misma respuesta.
    let r = en.post(&ruta(id1), llave, &buena).await;
    assert_eq!(r.json()["id"], id2.to_string());

    // También rechazada: se encadena y sigue apuntando al talonario.
    en.esperar_estado(id2, EstadoDocumento::Rechazado).await;
    en.sim.fijar_escenario(Escenario::default());
    let r = en.post(&ruta(id2), "t-5", &buena).await;
    assert_eq!(r.estado.as_u16(), 201);
    let id3: Uuid = r.json()["id"].as_str().unwrap().parse().unwrap();
    en.esperar_estado(id3, EstadoDocumento::Aceptado).await;
    en.esperar_outbox_vacio(id3).await;

    let xml = en.get(&format!("/v1/documentos/{id3}/xml")).await;
    let xml = String::from_utf8(xml.cuerpo.to_vec()).unwrap();
    let i = xml.find("<cac:AdditionalDocumentReference>").unwrap();
    let f = xml.find("</cac:AdditionalDocumentReference>").unwrap();
    let doc1 = en.documento(id1).await;
    assert!(xml[i..f].contains(&format!("<cbc:ID>{n1}</cbc:ID>")));
    assert!(xml[i..f].contains(&doc1.cufe));
    assert!(xml.contains("<cbc:ID>CONT3</cbc:ID>"));
    // El original no cambia.
    assert_eq!(doc1.estado, EstadoDocumento::Rechazado);

    // La cadena se ve en la consulta.
    let j = en.get(&format!("/v1/documentos/{id2}")).await.json();
    assert_eq!(j["reemplaza_id"], id1.to_string());
    assert_eq!(j["reemplazado_por"], id3.to_string());

    // Talonario (1) + validada (1): el talonario no se vuelve a enviar.
    en.esperar_correos(2).await;
    for id in [id2, id3] {
        assert!(
            en.store()
                .entrega_en(CanalEntrega::Contingencia, id)
                .await
                .unwrap()
                .is_none()
        );
    }
    esperar_metrica(
        &en,
        &w,
        "fe_contingencia_documentos{estado=\"rechazado\"} 0",
    )
    .await;
    w.detener().await;
    assert_eq!(en.smtp.mensajes().len(), 2);
}

/// Si el correo del talonario seguía pendiente cuando la DIAN rechaza la
/// transcripción, sale igual: es la factura que se expidió.
#[tokio::test]
async fn el_talonario_se_entrega_aunque_se_rechace_la_transcripcion() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    en.smtp.caer(true);
    activar(&en, "act-s").await;
    let w = en.worker("w-s", sin_fallas());
    let (id, _) = emitir_03(&en, "s-1", true).await;
    rechazar_todo(&en);
    restablecer(&en, "res-s").await;
    en.esperar_estado(id, EstadoDocumento::Rechazado).await;
    assert!(en.smtp.mensajes().is_empty());
    en.smtp.caer(false);
    en.esperar_correos(1).await;
    assert_eq!(
        en.smtp.mensajes()[0].cabecera("Message-ID").as_deref(),
        Some(format!("<{id}.contingencia@{DOMINIO}>").as_str())
    );
    w.detener().await;
}

/// Si la DIAN no valida dentro de las 48 h siguientes al restablecimiento,
/// el documento cuenta como vencido (métrica de alarma).
#[tokio::test]
async fn contingencia_con_plazo_vencido_dispara_la_alarma() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    // La DIAN no responde: lo liberado queda sin validar.
    en.sim.fijar_escenario(Escenario {
        fallos_503: 1_000_000,
        ..Escenario::default()
    });
    activar(&en, "act-1").await;
    let (id, _) = emitir_03(&en, "c-1", false).await;
    restablecer(&en, "res-1").await;
    // Restablecido hace 49 h (como superusuario, sin triggers).
    let mut c = en.b.conexion_admin().await;
    fe_store::sqlx::raw_sql(
        "SET session_replication_role = replica;
         UPDATE fe.periodos_contingencia
            SET iniciado_en = now() - interval '50 hours',
                restablecido_en = now() - interval '49 hours';
         SET session_replication_role = origin;",
    )
    .execute(&mut c)
    .await
    .unwrap();
    let w = en.worker("w-1", sin_fallas());
    esperar_metrica(&en, &w, "fe_contingencia_documentos{estado=\"vencido\"} 1").await;
    let t = w.metricas.texto(None, None);
    assert!(
        t.lines()
            .any(|l| l.starts_with("fe_contingencia_proximo_limite_segundos -")),
        "{t}"
    );
    assert_ne!(en.documento(id).await.estado, EstadoDocumento::Aceptado);
    w.detener().await;
}

/// Activación automática (apagada por defecto): con el circuito de la DIAN
/// abierto más del umbral, se abre un periodo `automatico` y la siguiente
/// factura sale como 03.
#[tokio::test]
async fn activacion_automatica_por_circuit_breaker() {
    let Some(mut en) = Entorno::nuevo().await else {
        return;
    };
    en.contingencia_automatica = Some(Duration::from_millis(200));
    en.sim.fijar_escenario(Escenario {
        fallos_503: 1_000_000,
        ..Escenario::default()
    });
    let w = en.worker("w-1", sin_fallas());
    // Una factura normal abre el circuito (503 seguidos).
    let (_, _) = en.emitir("n-1", "1000.00", false).await;
    let pool = en.b.worker.pool().clone();
    let e = en.emisor_id;
    en.esperar(Duration::from_secs(20), "periodo automático", || {
        let pool = pool.clone();
        async move {
            fe_store::sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM periodos_contingencia
                  WHERE emisor_id = $1 AND origen = 'automatico' AND restablecido_en IS NULL",
            )
            .bind(e)
            .fetch_one(&pool)
            .await
            .unwrap()
                == 1
        }
    })
    .await;
    let (_, numero) = emitir_03(&en, "c-1", false).await;
    assert_eq!(numero, "CONT1");
    w.detener().await;
}
