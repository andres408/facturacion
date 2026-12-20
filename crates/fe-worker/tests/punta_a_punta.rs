//! Punta a punta: API → outbox → worker → simulador DIAN → aceptado →
//! PDF + `AttachedDocument` → correo con el ZIP → `GET /pdf`.
//!
//! Requiere el Postgres efímero de `scripts/ci-local.sh` (paso `postgres`);
//! sin él las pruebas se omiten (o fallan con `FE_PG_PRUEBAS_EXIGIR=1`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use comun::*;
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::xades::{OpcionesVerificacion, verificar_firma_con};
use fe_dian::Metodo;
use fe_dian::simulador::Escenario;
use fe_dian::zip::{LimitesZip, desempaquetar};
use fe_store::entrega::EstadoEntrega;
use fe_store::{EstadoDocumento, TipoArtefacto};
use fe_worker::procesar::Fallas;
use time::OffsetDateTime;
use uuid::Uuid;

fn sin_fallas() -> Arc<Fallas> {
    Arc::new(Fallas::default())
}

async fn conteo(en: &Entorno, sql: &str, id: Uuid) -> i64 {
    fe_store::sqlx::query_scalar(fe_store::sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .fetch_one(en.b.migrador.pool())
        .await
        .unwrap()
}

/// Bytes de un artefacto del documento.
async fn artefacto(en: &Entorno, id: Uuid, tipo: TipoArtefacto) -> Vec<u8> {
    use fe_store::almacen::AlmacenObjetos as _;
    let a = en.store().artefacto(id, tipo).await.unwrap().unwrap();
    en.almacen.leer(&a.llave_objeto).await.unwrap()
}

#[tokio::test]
async fn flujo_completo_factura_y_nota() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, cufe) = en.emitir("f-1", "1000.00", true).await;
    // Antes del worker: el PDF aún no existe (409 con el estado).
    let r = en.get(&format!("/v1/documentos/{id}/pdf")).await;
    assert_eq!(r.estado.as_u16(), 409);
    assert_eq!(r.json()["codigo"], "representacion_pendiente");

    let w = en.worker("w-1", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;

    // Documento y entrega.
    let doc = en.documento(id).await;
    assert_eq!(doc.codigo_dian.as_deref(), Some("00"));
    let entrega = en.store().entrega(id).await.unwrap().unwrap();
    assert_eq!(entrega.estado, EstadoEntrega::Enviado);
    assert_eq!(entrega.message_id, format!("<{id}@{DOMINIO}>"));
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 1);

    // XML firmado por la API.
    let r = en.get(&format!("/v1/documentos/{id}/xml")).await;
    assert_eq!(r.estado.as_u16(), 200);
    let xml = r.cuerpo;

    // PDF por la API: el QR apunta a habilitación con el CUFE.
    let r = en.get(&format!("/v1/documentos/{id}/pdf")).await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(r.cabecera("content-type"), Some("application/pdf"));
    let pdf = r.cuerpo;
    assert!(pdf.starts_with(b"%PDF-1.4"));
    let qr = fe_pdf::pruebas::leer_qr(&pdf).expect("QR legible");
    // §11.7 (pág. 673-675): campos del XML y la URL de habilitación.
    assert!(qr.starts_with(&format!("NumFac: {}\n", doc.numero)), "{qr}");
    assert!(qr.contains(&format!("\nNitFac: {}\n", en.nit)), "{qr}");
    assert!(qr.contains(&format!("\nDocAdq: {CEDULA_ADQ}\n")), "{qr}");
    assert!(qr.contains(&format!("\nCUFE: {cufe}\n")), "{qr}");
    assert!(
        qr.ends_with(&format!(
            "\nhttps://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey={cufe}"
        )),
        "{qr}"
    );
    let textos = fe_pdf::pruebas::textos(&pdf).join("\n");
    assert!(textos.contains(&cufe));
    assert!(textos.contains("Documento validado por la DIAN"));
    // Leyenda del software solo con datos del XML (§5.8).
    assert!(textos.contains("Proveedor del software"));
    assert!(textos.contains(SOFTWARE_ID));

    // AttachedDocument: firma válida, CDATA = XML firmado byte a byte y AR
    // = el registrado.
    let r = en.get(&format!("/v1/documentos/{id}/attached")).await;
    assert_eq!(r.estado.as_u16(), 200);
    let ad = r.cuerpo;
    let pki = PkiPruebas::global();
    verificar_firma_con(
        &ad,
        &pki.ancla(),
        &OpcionesVerificacion::en(OffsetDateTime::now_utc()),
    )
    .expect("firma del AttachedDocument");
    let (dentro, ar) = fe_ubl::attached::contenidos(&ad).unwrap();
    assert_eq!(dentro, xml, "CDATA distinto del XML firmado");
    assert_eq!(
        ar,
        artefacto(&en, id, TipoArtefacto::ApplicationResponse).await
    );

    // Correo: destinatario, asunto del anexo §9.1, Message-ID fijo y un ZIP
    // con el AD y el PDF (los mismos bytes publicados).
    let m = &en.smtp.mensajes()[0];
    assert!(m.autenticado);
    assert_eq!(m.para, vec![format!("<{CORREO_ADQ}>")]);
    let asunto = m.cabecera("Subject").unwrap();
    assert_eq!(
        asunto,
        format!(
            "{};Emisor de Pruebas S.A.S.;{};01;Emisor de Pruebas S.A.S.;Pruebas",
            en.nit, doc.numero
        )
    );
    assert_eq!(
        m.cabecera("Message-ID").unwrap(),
        format!("<{id}@{DOMINIO}>")
    );
    let (nombre_zip, zip) = m.adjunto_zip().expect("adjunto ZIP");
    assert!(nombre_zip.starts_with("ad") && nombre_zip.ends_with(".zip"));
    let entradas = desempaquetar(&zip, &LimitesZip::default()).unwrap();
    assert_eq!(entradas.len(), 2);
    let base = nombre_zip.trim_end_matches(".zip");
    // AE04b (pág. 264): el ID del contenedor es su consecutivo propio (el
    // nombre `ad…`), no el número de la factura.
    let ad_txt = String::from_utf8_lossy(&ad);
    assert!(
        ad_txt.contains(&format!("<cbc:ID>{base}</cbc:ID>")),
        "ID del AD"
    );
    assert!(ad_txt.contains(&format!(
        "<cbc:ParentDocumentID>{}</cbc:ParentDocumentID>",
        doc.numero
    )));
    assert_eq!(entradas[0].0, format!("{base}.xml"));
    assert_eq!(entradas[0].1, ad);
    assert_eq!(entradas[1].0, format!("{base}.pdf"));
    assert_eq!(entradas[1].1, pdf);

    // La consulta muestra la entrega.
    assert_eq!(
        en.get(&format!("/v1/documentos/{id}")).await.json()["entrega"],
        "enviado"
    );

    // Accesos (Ley 1581): xml, pdf y attached.
    let accesos = conteo(
        &en,
        "SELECT count(*) FROM accesos WHERE documento_id = $1",
        id,
    )
    .await;
    assert_eq!(accesos, 3);

    // Nota crédito: mismo flujo, asunto con código 91.
    let r = en
        .post(
            "/v1/notas-credito",
            "nc-1",
            &nota_credito_json(&id.to_string()),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let nc: Uuid = r.json()["id"].as_str().unwrap().parse().unwrap();
    en.esperar_estado(nc, EstadoDocumento::Aceptado).await;
    en.esperar_correos(2).await;
    let m = &en.smtp.mensajes()[1];
    assert!(m.cabecera("Subject").unwrap().contains(";91;"));

    // Nombres de archivo DIAN: uno por tipo y documento, consecutivos.
    let nombres: Vec<String> = fe_store::sqlx::query_scalar(
        "SELECT nombre FROM archivos_documento WHERE documento_id = $1 ORDER BY tipo",
    )
    .bind(id)
    .fetch_all(en.b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(nombres.len(), 3, "{nombres:?}");
    assert!(
        nombres
            .iter()
            .any(|n| n.starts_with("fv") && n.ends_with("00000001.xml"))
    );

    w.detener().await;
}

#[tokio::test]
async fn rechazo_guarda_el_ar_y_no_entrega() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    en.sim.fijar_escenario(Escenario {
        regla_forzada: Some(("FAD06".into(), "Rechazo forzado de prueba".into())),
        ..Escenario::default()
    });
    let (id, _) = en.emitir("r-1", "10.00", true).await;
    let w = en.worker("w-r", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Rechazado).await;
    en.esperar_outbox_vacio(id).await;
    w.detener().await;
    assert!(
        en.store()
            .artefacto(id, TipoArtefacto::ApplicationResponse)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        en.store()
            .artefacto(id, TipoArtefacto::Pdf)
            .await
            .unwrap()
            .is_none()
    );
    assert!(en.smtp.mensajes().is_empty());
    let r = en.get(&format!("/v1/documentos/{id}/pdf")).await;
    assert_eq!(r.estado.as_u16(), 409);
    assert_eq!(r.json()["codigo"], "documento_rechazado");
    let rechazos = conteo(
        &en,
        "SELECT count(*) FROM auditoria WHERE entidad_id = $1 AND tipo = 'documento.rechazo'",
        id,
    )
    .await;
    assert_eq!(rechazos, 1);
}

#[tokio::test]
async fn incierto_se_reconcilia_sin_reenviar() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    // La DIAN procesa pero la respuesta no llega (timeout).
    en.sim.fijar_escenario(Escenario {
        // El envío y las 3 verificaciones del cliente (GetStatus) sin
        // respuesta: el cliente devuelve EnvioIncierto sin reenviar.
        timeouts: 4,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(3),
        ..Escenario::default()
    });
    let (id, _) = en.emitir("i-1", "10.00", true).await;
    // El envío con sus verificaciones (~6 s) dura más que el lease (3 s):
    // la renovación lo mantiene.
    let w = en.worker("w-i", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Incierto).await;
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    en.esperar_correos(1).await;
    w.detener().await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 1, "no se reenvía");
    assert!(en.sim.conteo(Metodo::GetStatus) >= 2);
    let paso_por_incierto = conteo(
        &en,
        "SELECT count(*) FROM auditoria WHERE entidad_id = $1 AND tipo = 'documento.estado' AND evento::jsonb->'datos'->>'a' = 'incierto'",
        id,
    )
    .await;
    assert_eq!(paso_por_incierto, 1);
}

#[tokio::test]
async fn smtp_caido_reintenta_sin_duplicar() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    en.smtp.caer(true);
    let (id, _) = en.emitir("s-1", "10.00", true).await;
    let w = en.worker("w-s", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    let smtp = &en.smtp;
    en.esperar(Duration::from_secs(20), "rechazos SMTP", || async move {
        smtp.rechazos() >= 2
    })
    .await;
    let e = en.store().entrega(id).await.unwrap().unwrap();
    assert_eq!(e.estado, EstadoEntrega::Enviando);
    assert!(e.intentos >= 2);
    en.smtp.caer(false);
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    // Unos ciclos más: nada se reenvía.
    tokio::time::sleep(Duration::from_millis(800)).await;
    w.detener().await;
    assert_eq!(en.smtp.mensajes().len(), 1);
    assert_eq!(
        en.store().entrega(id).await.unwrap().unwrap().estado,
        EstadoEntrega::Enviado
    );
}

#[tokio::test]
async fn reinicio_tras_la_dian_no_reenvia() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("c-1", "10.00", true).await;
    // El primer worker "muere" después de la respuesta de la DIAN.
    let fallas = sin_fallas();
    fallas.tras_dian.store(true, Ordering::SeqCst);
    let w1 = en.worker("w-caido", Arc::clone(&fallas));
    let f = Arc::clone(&fallas);
    en.esperar(Duration::from_secs(20), "caída simulada", || {
        let f = Arc::clone(&f);
        async move { !f.tras_dian.load(Ordering::SeqCst) }
    })
    .await;
    w1.detener().await;
    assert_eq!(en.documento(id).await.estado, EstadoDocumento::Enviado);
    // Otro proceso retoma tras vencer el lease: GetStatus, no reenvío.
    let w2 = en.worker("w-nuevo", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    w2.detener().await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 1, "sin doble envío");
    assert_eq!(en.smtp.mensajes().len(), 1, "sin doble correo");
}

#[tokio::test]
async fn reinicio_antes_del_smtp_envia_una_vez() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("c-2", "10.00", true).await;
    let fallas = sin_fallas();
    fallas.antes_smtp.store(true, Ordering::SeqCst);
    let w1 = en.worker("w-caido-2", Arc::clone(&fallas));
    let f = Arc::clone(&fallas);
    en.esperar(Duration::from_secs(20), "caída simulada", || {
        let f = Arc::clone(&f);
        async move { !f.antes_smtp.load(Ordering::SeqCst) }
    })
    .await;
    w1.detener().await;
    assert!(en.smtp.mensajes().is_empty());
    let w2 = en.worker("w-nuevo-2", sin_fallas());
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    w2.detener().await;
    assert_eq!(en.smtp.mensajes().len(), 1);
    // PDF y AD generados una sola vez (deterministas: el reintento produjo
    // los mismos bytes y no hubo conflicto en el almacén).
    let n = conteo(
        &en,
        "SELECT count(*) FROM artefactos WHERE documento_id = $1 AND tipo IN ('pdf', 'attached_document')",
        id,
    )
    .await;
    assert_eq!(n, 2);
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 1);
}

#[tokio::test]
async fn reinicio_tras_el_smtp_reenvia_con_el_mismo_message_id() {
    // Ventana residual documentada (al menos una vez): el SMTP aceptó y el
    // proceso murió antes de marcar `enviado`. El reintento reenvía con el
    // MISMO Message-ID (los clientes de correo lo deduplican).
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("c-3", "10.00", true).await;
    let fallas = sin_fallas();
    fallas.tras_smtp.store(true, Ordering::SeqCst);
    let w1 = en.worker("w-caido-3", Arc::clone(&fallas));
    en.esperar_correos(1).await;
    w1.detener().await;
    let w2 = en.worker("w-nuevo-3", sin_fallas());
    en.esperar_correos(2).await;
    en.esperar_outbox_vacio(id).await;
    w2.detener().await;
    let m = en.smtp.mensajes();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].cabecera("Message-ID"), m[1].cabecera("Message-ID"));
    assert_eq!(m[0].adjunto_zip().unwrap().1, m[1].adjunto_zip().unwrap().1);
}

#[tokio::test]
async fn dos_workers_en_paralelo() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let mut ids = Vec::new();
    for i in 0..8 {
        ids.push(en.emitir(&format!("p-{i}"), "10.00", true).await.0);
    }
    let a = en.worker("w-a", sin_fallas());
    let b = en.worker("w-b", sin_fallas());
    for id in &ids {
        en.esperar_estado(*id, EstadoDocumento::Aceptado).await;
    }
    en.esperar_correos(ids.len()).await;
    for id in &ids {
        en.esperar_outbox_vacio(*id).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (ma, mb) = (Arc::clone(&a.metricas), Arc::clone(&b.metricas));
    a.detener().await;
    b.detener().await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 8);
    let m = en.smtp.mensajes();
    assert_eq!(m.len(), 8);
    let mut mids: Vec<_> = m.iter().map(|x| x.cabecera("Message-ID")).collect();
    mids.sort();
    mids.dedup();
    assert_eq!(mids.len(), 8);
    // Ambos trabajaron.
    assert!(ma.conteo_eventos("completado") > 0);
    assert!(mb.conteo_eventos("completado") > 0);
    // Nombres de archivo sin repetir (consecutivo por emisor y tipo).
    let fv: i64 = fe_store::sqlx::query_scalar(
        "SELECT count(DISTINCT nombre) FROM archivos_documento WHERE tipo = 'fv'",
    )
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(fv, 8);
}

#[tokio::test]
async fn adquirente_sin_correo() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("n-1", "10.00", false).await;
    let w = en.worker("w-n", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    en.esperar_outbox_vacio(id).await;
    w.detener().await;
    assert_eq!(
        en.store().entrega(id).await.unwrap().unwrap().estado,
        EstadoEntrega::SinCorreo
    );
    assert!(en.smtp.mensajes().is_empty());
    // El PDF igual existe.
    assert_eq!(
        en.get(&format!("/v1/documentos/{id}/pdf"))
            .await
            .estado
            .as_u16(),
        200
    );
}

#[tokio::test]
async fn lease_perdido_durante_la_generacion_envia_una_vez() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("l-1", "10.00", true).await;
    // El worker A queda "lento" con el PDF y el AD listos.
    let fallas = sin_fallas();
    fallas.pausa_antes_correo_ms.store(4000, Ordering::SeqCst);
    let a = en.worker("w-lento", Arc::clone(&fallas));
    let f = Arc::clone(&fallas);
    en.esperar(Duration::from_secs(20), "A en pausa", || {
        let f = Arc::clone(&f);
        async move { f.en_pausa.load(Ordering::SeqCst) }
    })
    .await;
    // A pierde el lease y B toma el evento.
    en.vencer_lease(id, "entregar_adquirente").await;
    let b = en.worker("w-rapido", sin_fallas());
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    // A sale de la pausa (o lo cancela la renovación): no envía.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let ma = Arc::clone(&a.metricas);
    a.detener().await;
    b.detener().await;
    assert_eq!(en.smtp.mensajes().len(), 1, "un solo envío SMTP");
    assert!(ma.conteo_eventos("lease_perdido") >= 1);
    assert_eq!(
        en.store().entrega(id).await.unwrap().unwrap().estado,
        EstadoEntrega::Enviado
    );
}

#[tokio::test]
async fn lease_perdido_durante_el_smtp_envia_una_vez() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("l-2", "10.00", true).await;
    // El servidor SMTP tarda en saludar a la primera conexión (A).
    en.smtp.pausar_saludo(4000);
    let a = en.worker("w-lento-smtp", sin_fallas());
    let smtp = &en.smtp;
    en.esperar(
        Duration::from_secs(20),
        "A conectado al SMTP",
        || async move { smtp.conexiones() >= 1 },
    )
    .await;
    en.vencer_lease(id, "entregar_adquirente").await;
    let b = en.worker("w-rapido-smtp", sin_fallas());
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let ma = Arc::clone(&a.metricas);
    a.detener().await;
    b.detener().await;
    // A se canceló a mitad del SMTP al perder el lease (no es un zombi).
    assert_eq!(en.smtp.mensajes().len(), 1, "un solo envío SMTP");
    assert!(ma.conteo_eventos("lease_perdido") >= 1);
}

async fn metrica(en: &Entorno, nombre: &str) -> String {
    use tower::ServiceExt as _;
    let app = fe_worker::http::router(
        Arc::new(fe_worker::metricas::Metricas::default()),
        en.store().clone(),
    );
    let r = app
        .oneshot(
            axum::http::Request::get("/metrics")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let t = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    String::from_utf8_lossy(&t)
        .lines()
        .find(|l| l.starts_with(nombre))
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn evento_fallido_visible_y_reencolado() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    en.smtp.caer(true);
    let (id, _) = en.emitir("x-1", "10.00", true).await;
    let w = en.worker("w-x", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    // Un solo intento para la entrega: con el SMTP caído agota y queda fallida.
    en.admin_sql(
        "UPDATE fe.outbox SET max_intentos = 1 WHERE documento_id = $1 AND evento = 'entregar_adquirente'",
        id,
    )
    .await;
    let store = en.store().clone();
    en.esperar(Duration::from_secs(20), "evento fallido", || {
        let store = store.clone();
        async move { !store.fallidos_por_evento().await.unwrap().is_empty() }
    })
    .await;
    assert_eq!(
        metrica(&en, "fe_outbox_fallidos{evento=\"entregar_adquirente\"}").await,
        "fe_outbox_fallidos{evento=\"entregar_adquirente\"} 1"
    );
    assert_eq!(
        en.get(&format!("/v1/documentos/{id}")).await.json()["entrega"],
        "fallida"
    );
    assert!(en.smtp.mensajes().is_empty());
    // El operador corrige (el SMTP vuelve) y reencola.
    en.smtp.caer(false);
    let fallidos = en.store().listar_fallidos(10).await.unwrap();
    assert_eq!(fallidos.len(), 1);
    let salida = fe_worker::admin::reencolar(en.store(), fallidos[0].id, "operador-prueba")
        .await
        .unwrap();
    assert!(salida.contains("entregar_adquirente"), "{salida}");
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    w.detener().await;
    assert_eq!(
        metrica(&en, "fe_outbox_fallidos{evento=\"entregar_adquirente\"}").await,
        "fe_outbox_fallidos{evento=\"entregar_adquirente\"} 0"
    );
    assert_eq!(
        en.get(&format!("/v1/documentos/{id}")).await.json()["entrega"],
        "enviado"
    );
    assert_eq!(en.smtp.mensajes().len(), 1);
    let auditado = conteo(
        &en,
        "SELECT count(*) FROM auditoria WHERE entidad_id = $1 AND tipo = 'outbox.reencolado'",
        id,
    )
    .await;
    assert_eq!(auditado, 1);
    // No se puede reencolar dos veces.
    assert!(
        fe_worker::admin::reencolar(en.store(), fallidos[0].id, "operador-prueba")
            .await
            .is_err()
    );
}

/// Racha de "no encontrado" del evento `consultar_estado` pendiente.
async fn racha(en: &Entorno, id: Uuid) -> Option<(i32, Option<String>)> {
    fe_store::sqlx::query_as(
        "SELECT no_encontrado_seguidos, ultimo_error FROM outbox
          WHERE documento_id = $1 AND evento = 'consultar_estado'
            AND completado_en IS NULL AND fallido_en IS NULL",
    )
    .bind(id)
    .fetch_optional(en.b.migrador.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn reenvia_solo_tras_n_no_encontrado_seguidos() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    // La DIAN nunca recibió el envío: el SendBillSync y las consultas de
    // verificación del cliente no responden (sin procesar). Queda incierto.
    en.sim.fijar_escenario(Escenario {
        timeouts: 4,
        procesar_en_timeout: false,
        espera_timeout: Duration::from_secs(2),
        ..Escenario::default()
    });
    let (id, _) = en.emitir("r-1", "10.00", true).await;
    let w = en.worker("w-r", sin_fallas());
    en.esperar_estado(id, EstadoDocumento::Incierto).await;
    // Dos "no encontrado" seguidos (reenviar_tras = 3 en las pruebas).
    en.esperar(Duration::from_secs(30), "racha de 2", || async {
        racha(&en, id).await.is_some_and(|(n, _)| n >= 2)
    })
    .await;
    assert_eq!(racha(&en, id).await.unwrap().0, 2, "no se pasó de 2");
    // El simulador cuenta los envíos que procesó: el primero no llegó.
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 0);
    // Errores de red: ni suman ni reinician la racha.
    en.sim.fijar_escenario(Escenario {
        fallos_503: 6,
        ..Escenario::default()
    });
    en.esperar(
        Duration::from_secs(30),
        "error de red registrado",
        || async {
            racha(&en, id)
                .await
                .is_some_and(|(_, e)| e.as_deref().is_some_and(|e| e != "no-encontrado"))
        },
    )
    .await;
    let (n, e) = racha(&en, id).await.unwrap();
    assert_eq!(n, 2, "un error de red ({e:?}) no cuenta");
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 0, "aún sin reenvío");
    // Tercer "no encontrado": un reenvío y la DIAN lo acepta.
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    en.esperar_correos(1).await;
    en.esperar_outbox_vacio(id).await;
    w.detener().await;
    assert_eq!(en.sim.conteo(Metodo::SendBillSync), 1, "un solo reenvío");
    let reenvios = conteo(
        &en,
        "SELECT count(*) FROM auditoria WHERE entidad_id = $1 AND tipo = 'documento.estado' AND evento::jsonb->'datos'->>'de' = 'incierto' AND evento::jsonb->'datos'->>'a' = 'enviado'",
        id,
    )
    .await;
    assert_eq!(reenvios, 1, "incierto -> enviado una sola vez");
}
