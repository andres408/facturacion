//! Punta a punta RADIAN (Fase 6A): buzón de recepción, eventos del
//! adquirente 030 → 032 → 033 (y 031) aceptados por el simulador, orden
//! inválido rechazado localmente, defensas del buzón (firmante, contenido
//! contra la copia de la DIAN), reenvío conciliado tras `LGC01`, caída
//! después de transmitir, y aceptación tácita (034) por plazo con los
//! relojes inyectables del worker y del simulador.
//!
//! Requiere el Postgres efímero de `scripts/ci-local.sh` (paso `postgres`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use comun::radian::*;
use comun::*;
use fe_dian::Metodo;
use fe_dian::simulador::Escenario;
use fe_domain::radian::TipoEvento;
use fe_store::EstadoDocumento;
use fe_worker::procesar::Fallas;
use uuid::Uuid;

/// Logs a la salida de la prueba (se ven solo si falla).
fn trazas() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing::Level::INFO)
        .try_init();
}

fn sin_fallas() -> Arc<Fallas> {
    Arc::new(Fallas::default())
}

const XML: &str = "application/xml";

/// ZIP con una entrada de nombre arbitrario (`empaquetar` no lo permite):
/// se arma con un nombre válido de la misma longitud y se reemplaza en las
/// cabeceras local y central (el CRC cubre solo el contenido).
fn zip_con_nombre(nombre: &str, contenido: &[u8]) -> Vec<u8> {
    let falso = format!("{}.xml", "q".repeat(nombre.len() - 4));
    let mut z = fe_dian::zip::empaquetar(&[(falso.as_str(), contenido)]).unwrap();
    let mut n = 0;
    let mut i = 0;
    while let Some(p) = z[i..]
        .windows(falso.len())
        .position(|w| w == falso.as_bytes())
    {
        z[i + p..i + p + falso.len()].copy_from_slice(nombre.as_bytes());
        i += p + falso.len();
        n += 1;
    }
    assert_eq!(n, 2, "nombre en la cabecera local y en la central");
    z
}

async fn esperar_recibido(en: &Entorno, id: &str, estado: &str) -> serde_json::Value {
    let mut ultimo = serde_json::Value::Null;
    for _ in 0..400 {
        let r = en.get(&format!("/v1/recepcion/{id}")).await;
        assert_eq!(r.estado.as_u16(), 200);
        ultimo = r.json();
        if ultimo["estado"] == estado {
            return ultimo;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("el recibido no llegó a {estado}: {ultimo}");
}

/// Espera a que todos los eventos del recibido estén en `estado`.
async fn esperar_eventos(en: &Entorno, id: &str, n: usize, estado: &str) -> serde_json::Value {
    let mut ultimo = serde_json::Value::Null;
    for _ in 0..400 {
        ultimo = en.get(&format!("/v1/recepcion/{id}")).await.json();
        let ev = ultimo["eventos"].as_array().cloned().unwrap_or_default();
        if ev.len() == n && ev.iter().all(|e| e["estado"] == estado) {
            return ultimo;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("eventos sin llegar a {estado}: {ultimo}");
}

fn persona() -> serde_json::Value {
    serde_json::json!({
        "tipo_documento": "13",
        "numero": "1020304050",
        "nombres": "Persona",
        "apellidos": "Ficticia"
    })
}

#[tokio::test]
async fn buzon_y_eventos_del_adquirente() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (ad, cufe) = attached_proveedor(&en, "FP1").await;
    let r = en.post_bytes("/v1/recepcion", "r-1", XML, ad.clone()).await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let j = r.json();
    let id = j["id"].as_str().unwrap().to_owned();
    assert_eq!(j["cufe"], cufe.as_str());
    assert_eq!(j["estado"], "recibido");
    assert_eq!(j["nit_proveedor"], NIT_PROVEEDOR);
    assert_eq!(j["valor_total"], "297500.00");
    // La razón social del proveedor no sale en la API (va cifrada).
    assert!(!String::from_utf8_lossy(&r.cuerpo).contains(NOMBRE_PROVEEDOR));
    // Idempotencia: misma llave y cuerpo → misma respuesta; otro cuerpo → 422.
    let r2 = en.post_bytes("/v1/recepcion", "r-1", XML, ad.clone()).await;
    assert_eq!(r2.cuerpo, r.cuerpo);
    let otro = en
        .post_bytes("/v1/recepcion", "r-1", XML, b"<x/>".to_vec())
        .await;
    assert_eq!(otro.estado.as_u16(), 422);
    // La misma factura con otra llave: 409.
    let dup = en.post_bytes("/v1/recepcion", "r-2", XML, ad.clone()).await;
    assert_eq!(dup.estado.as_u16(), 409);
    // Sin validar por la DIAN no hay eventos.
    let ruta = format!("/v1/recepcion/{id}/eventos");
    let r = en
        .post(
            &ruta,
            "e-0",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        409,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["codigo"], "recibido_no_validado");

    let w = en.worker("w-radian", sin_fallas());
    let v = esperar_recibido(&en, &id, "validado").await;
    assert_eq!(v["estado_radian"], "sin_eventos");

    // En contingencia no se generan eventos (anexo §12.1, pág. 679).
    let r = en
        .post_operador(
            "/v1/contingencia",
            "act-ev",
            &serde_json::json!({ "motivo": "sin-conexion" }),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let r = en
        .post(
            &ruta,
            "e-cont",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    assert_eq!(r.json()["codigo"], "evento_en_contingencia");
    let r = en
        .post_operador(
            "/v1/contingencia/restablecer",
            "res-ev",
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 200);

    // Sin llave de idempotencia: 400.
    let sin_llave = en
        .llamar(
            axum::http::Request::post(&ruta)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(axum::body::Body::from(r#"{"tipo":"030"}"#))
                .unwrap(),
        )
        .await;
    assert_eq!(sin_llave.estado.as_u16(), 400);
    // 031 sin 030/032: orden inválido, rechazado localmente (LGC03).
    let r = en
        .post(
            &ruta,
            "e-1",
            &serde_json::json!({"tipo": "031", "concepto": "01"}),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        409,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["codigo"], "orden_radian");
    assert!(
        r.json()["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("LGC")
    );
    // 030 sin persona: 422.
    let r = en
        .post(&ruta, "e-2", &serde_json::json!({"tipo": "030"}))
        .await;
    assert_eq!(r.estado.as_u16(), 422);
    // 034 la emite el facturador, no el adquirente.
    let r = en
        .post(&ruta, "e-3", &serde_json::json!({"tipo": "034"}))
        .await;
    assert_eq!(r.estado.as_u16(), 422);

    // 030, 032 y 033: los tres en seguida; el worker los transmite en orden.
    for (llave, cuerpo) in [
        (
            "e-030",
            serde_json::json!({"tipo": "030", "persona": persona()}),
        ),
        (
            "e-032",
            serde_json::json!({"tipo": "032", "persona": persona()}),
        ),
        (
            "e-033",
            serde_json::json!({"tipo": "033", "nota": "Aceptada"}),
        ),
    ] {
        let r = en.post(&ruta, llave, &cuerpo).await;
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{llave}: {}",
            String::from_utf8_lossy(&r.cuerpo)
        );
        assert_eq!(r.json()["estado"], "firmado");
        // Repetido con la misma llave: misma respuesta.
        let r2 = en.post(&ruta, llave, &cuerpo).await;
        assert_eq!(r2.cuerpo, r.cuerpo);
    }
    // Un segundo 030 (otra llave): LGC01.
    let r = en
        .post(
            &ruta,
            "e-030b",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    let v = esperar_eventos(&en, &id, 3, "aceptado").await;
    assert_eq!(v["estado_radian"], "aceptada_expresa");
    let tipos: Vec<_> = v["eventos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["tipo"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(tipos, ["030", "032", "033"]);
    assert_eq!(en.sim.eventos_de(&cufe), vec!["030", "032", "033"]);
    assert_eq!(en.sim.conteo(Metodo::SendEventUpdateStatus), 3);
    // Tras la 033 ya no cabe un reclamo.
    let r = en
        .post(
            &ruta,
            "e-031",
            &serde_json::json!({"tipo": "031", "concepto": "02"}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    // Otro emisor no ve el recibido (alcance): un id inexistente da 404.
    let r = en.get(&format!("/v1/recepcion/{}", Uuid::new_v4())).await;
    assert_eq!(r.estado.as_u16(), 404);
    w.detener().await;
}

#[tokio::test]
async fn defensas_del_buzon() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (ad, _) = attached_proveedor(&en, "FP2").await;
    let rechazo = |r: &Resp| {
        assert_eq!(
            r.estado.as_u16(),
            422,
            "{}",
            String::from_utf8_lossy(&r.cuerpo)
        );
    };
    // ZIP válido (§9.2) con el AD y un PDF: aceptado.
    let zip = fe_dian::zip::empaquetar(&[
        ("adFP2.xml", ad.as_slice()),
        ("adFP2.pdf", b"%PDF-1.4".as_slice()),
    ])
    .unwrap();
    let r = en
        .post_bytes("/v1/recepcion", "z-ok", "application/zip", zip)
        .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );

    // ZIP bomb: una entrada de 64 MiB de ceros (comprime a ~64 KiB).
    let bomba = vec![0u8; 64 * 1024 * 1024];
    let zip = fe_dian::zip::empaquetar(&[("ad.xml", bomba.as_slice())]).unwrap();
    assert!(zip.len() < 1024 * 1024);
    rechazo(
        &en.post_bytes("/v1/recepcion", "z-bomba", "application/zip", zip)
            .await,
    );
    // Path traversal en el nombre de la entrada.
    for nombre in ["../../etc/ad.xml", "/abs/ad.xml", "dir\\ad.xml"] {
        let zip = zip_con_nombre(nombre, &ad);
        rechazo(
            &en.post_bytes("/v1/recepcion", nombre, "application/zip", zip)
                .await,
        );
    }
    // Dos XML en el ZIP.
    let zip =
        fe_dian::zip::empaquetar(&[("a.xml", ad.as_slice()), ("b.xml", ad.as_slice())]).unwrap();
    rechazo(
        &en.post_bytes("/v1/recepcion", "z-dos", "application/zip", zip)
            .await,
    );
    // DTD / entidad externa (XXE).
    let xxe = b"<?xml version=\"1.0\"?><!DOCTYPE AttachedDocument [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><AttachedDocument>&e;</AttachedDocument>".to_vec();
    rechazo(&en.post_bytes("/v1/recepcion", "x-dtd", XML, xxe).await);
    // Firma alterada: un dígito del total de la factura dentro del CDATA.
    let alterado = String::from_utf8(ad.clone()).unwrap().replacen(
        "297500.00</cbc:PayableAmount>",
        "297501.00</cbc:PayableAmount>",
        1,
    );
    assert_ne!(alterado.as_bytes(), ad.as_slice());
    let r = en
        .post_bytes("/v1/recepcion", "x-firma", XML, alterado.into_bytes())
        .await;
    rechazo(&r);
    assert!(String::from_utf8_lossy(&r.cuerpo).contains("firma"));
    // Adquirente ajeno: la factura es para otro NIT.
    let (xml, cufe) = factura_proveedor("FP3", emisor("900373979"));
    en.sim.registrar_factura_externa(&cufe, "FP3", &xml);
    let (ajeno, _) = attached_de(&en, &xml, &cufe, "FP3").await;
    let r = en.post_bytes("/v1/recepcion", "x-ajeno", XML, ajeno).await;
    rechazo(&r);
    assert!(String::from_utf8_lossy(&r.cuerpo).contains("adquirente"));
    // Firmada con un certificado que no es del proveedor (otro NIT).
    let (xml, cufe) = factura_proveedor_con("FP4", emisor(&en.nit), &firmador(), "250000.00");
    en.sim.registrar_factura_externa(&cufe, "FP4", &xml);
    let (otro_firmante, _) = attached_de(&en, &xml, &cufe, "FP4").await;
    let r = en
        .post_bytes("/v1/recepcion", "x-firmante", XML, otro_firmante)
        .await;
    rechazo(&r);
    assert!(
        String::from_utf8_lossy(&r.cuerpo).contains("proveedor"),
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    // Total fuera de numeric(20,2) y demás campos de terceros: 422 antes
    // de la base (`FacturaRecibida::validar_campos`, probado en fe-ubl: el
    // dominio no deja generar una factura así).
    // Demasiado grande.
    let r = en
        .post_bytes(
            "/v1/recepcion",
            "x-grande",
            XML,
            vec![b' '; fe_api::recepcion::MAX_RECEPCION + 1],
        )
        .await;
    assert!(matches!(r.estado.as_u16(), 413 | 422), "{}", r.estado);
    // Nada de lo rechazado quedó guardado.
    let n: i64 = fe_store::sqlx::query_scalar(
        "SELECT count(*) FROM fe.documentos_recibidos WHERE emisor_id = $1",
    )
    .bind(en.emisor_id)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(n, 1);
}

/// Mueve los relojes del worker y del simulador `dias` días adelante.
fn adelantar(en: &Entorno, dias: i64) {
    en.desfase.store(dias * 86_400, Ordering::SeqCst);
    en.sim.fijar_desfase(time::Duration::days(dias));
}

/// Factura propia aceptada con `030` y `032` del adquirente fechados
/// `atraso` atrás, registrados (API y "DIAN") ahora.
async fn factura_con_recibo(
    en: &Entorno,
    llave: &str,
    atraso: time::Duration,
) -> (Uuid, String, String) {
    let (id, cufe) = en.emitir(llave, "1000.00", true).await;
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    let numero = en.documento(id).await.numero;
    let t0 = ahora() - atraso;
    let ruta = format!("/v1/documentos/{id}/eventos-recibidos");
    for (tipo, n) in [(TipoEvento::Acuse, "AC1"), (TipoEvento::ReciboBien, "AC2")] {
        let xml = evento_adquirente(tipo, n, CEDULA_ADQ, &en.nit, &numero, &cufe, t0);
        let r = en
            .post_bytes(&ruta, &format!("{llave}-{n}"), XML, xml.clone())
            .await;
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{}",
            String::from_utf8_lossy(&r.cuerpo)
        );
        en.sim.registrar_evento_externo(&xml).unwrap();
    }
    (id, cufe, numero)
}

async fn contar_034(en: &Entorno, id: Uuid, estado: Option<&str>) -> i64 {
    fe_store::sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM fe.eventos_radian
          WHERE documento_id = $1 AND tipo = '034' AND ($2::text IS NULL OR estado = $2)",
    )
    .bind(id)
    .bind(estado)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap()
}

#[tokio::test]
async fn aceptacion_tacita_por_plazo() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    // Dos workers: el barrido de ambos encola y procesa una sola 034.
    let w1 = en.worker("w-tacita-1", sin_fallas());
    let w2 = en.worker("w-tacita-2", sin_fallas());
    let (id, cufe) = en.emitir("t-1", "1000.00", true).await;
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    let numero = en.documento(id).await.numero;
    let ruta = format!("/v1/documentos/{id}/eventos-recibidos");
    // El adquirente fecha el acuse y el recibo hace 15 días, pero los
    // transmite hoy: el plazo de la 034 corre desde la transmisión (LGC14),
    // no desde el IssueTime atrasado.
    let t0 = ahora() - time::Duration::days(15);
    let e030 = evento_adquirente(
        TipoEvento::Acuse,
        "AC1",
        CEDULA_ADQ,
        &en.nit,
        &numero,
        &cufe,
        t0,
    );
    let e032 = evento_adquirente(
        TipoEvento::ReciboBien,
        "AC2",
        CEDULA_ADQ,
        &en.nit,
        &numero,
        &cufe,
        t0,
    );

    // Defensas de la ingesta: emisor que no es el adquirente, otra factura,
    // firma alterada, firmante que no es el adquirente, otro ambiente.
    let ajeno = evento_adquirente(
        TipoEvento::Acuse,
        "X1",
        "1111111111",
        &en.nit,
        &numero,
        &cufe,
        t0,
    );
    let r = en.post_bytes(&ruta, "i-ajeno", XML, ajeno).await;
    assert_eq!(
        r.estado.as_u16(),
        422,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let otra = evento_adquirente(
        TipoEvento::Acuse,
        "X2",
        CEDULA_ADQ,
        &en.nit,
        &numero,
        &"ab".repeat(48),
        t0,
    );
    assert_eq!(
        en.post_bytes(&ruta, "i-otra", XML, otra)
            .await
            .estado
            .as_u16(),
        422
    );
    let alterado = String::from_utf8(e030.clone())
        .unwrap()
        .replacen("AC1", "AC9", 1);
    assert_eq!(
        en.post_bytes(&ruta, "i-alt", XML, alterado.into_bytes())
            .await
            .estado
            .as_u16(),
        422
    );
    let otro_firmante = evento_adquirente_con(
        TipoEvento::Acuse,
        "X3",
        CEDULA_ADQ,
        &en.nit,
        (&numero, &cufe),
        t0,
        fe_crypto::Ambiente::Pruebas,
        "2222222222",
    );
    let r = en.post_bytes(&ruta, "i-firmante", XML, otro_firmante).await;
    assert_eq!(r.estado.as_u16(), 422);
    assert!(String::from_utf8_lossy(&r.cuerpo).contains("certificado"));
    let produccion = evento_adquirente_con(
        TipoEvento::Acuse,
        "X4",
        CEDULA_ADQ,
        &en.nit,
        (&numero, &cufe),
        t0,
        fe_crypto::Ambiente::Produccion,
        CEDULA_ADQ,
    );
    let r = en.post_bytes(&ruta, "i-ambiente", XML, produccion).await;
    assert_eq!(r.estado.as_u16(), 422);
    assert!(String::from_utf8_lossy(&r.cuerpo).contains("ambiente"));
    // 032 antes que 030: orden.
    assert_eq!(
        en.post_bytes(&ruta, "i-032a", XML, e032.clone())
            .await
            .estado
            .as_u16(),
        409
    );

    for (llave, xml) in [("i-030", &e030), ("i-032", &e032)] {
        let r = en.post_bytes(&ruta, llave, XML, xml.clone()).await;
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{}",
            String::from_utf8_lossy(&r.cuerpo)
        );
        assert_eq!(r.json()["estado"], "registrado");
        // El adquirente también los transmitió a la DIAN (hoy).
        en.sim.registrar_evento_externo(xml).unwrap();
    }
    let j = en.get(&format!("/v1/documentos/{id}")).await.json();
    assert_eq!(j["estado_radian"], "bien_recibido");

    // Hoy: el IssueTime del 032 tiene 15 días, pero se registró hoy; el
    // plazo no ha vencido y el barrido no emite la 034.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(contar_034(&en, id, None).await, 0);

    // 10 días después (worker y "DIAN"): venció el plazo de 3 días hábiles.
    // En contingencia, la 034 espera al restablecimiento.
    let r = en
        .post_operador(
            "/v1/contingencia",
            "act-034",
            &serde_json::json!({ "motivo": "sin-conexion" }),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    adelantar(&en, 10);
    // Tampoco una que ya estaba en cola.
    assert!(en.store().encolar_tacita(id).await.unwrap());
    en.esperar_outbox_vacio(id).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(contar_034(&en, id, None).await, 0);
    let r = en
        .post_operador(
            "/v1/contingencia/restablecer",
            "res-034",
            &serde_json::json!({}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 200);
    let pool = en.b.migrador.pool().clone();
    en.esperar(Duration::from_secs(30), "034 aceptada", || {
        let pool = pool.clone();
        async move {
            fe_store::sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM fe.eventos_radian
                  WHERE documento_id = $1 AND tipo = '034' AND estado = 'aceptado'",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
                == 1
        }
    })
    .await;
    let j = en.get(&format!("/v1/documentos/{id}")).await.json();
    assert_eq!(j["estado_radian"], "aceptada_tacita", "{j}");
    assert_eq!(en.sim.eventos_de(&cufe), vec!["030", "032", "034"]);
    // Una sola 034 aunque los dos barridos sigan corriendo.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(contar_034(&en, id, None).await, 1);
    assert_eq!(en.sim.conteo(Metodo::SendEventUpdateStatus), 1);
    // Nombre del XML de la 034 (§6.5.7): consecutivo `ar` del emisor.
    let nombre: String = fe_store::sqlx::query_scalar(
        "SELECT archivo_nombre FROM fe.eventos_radian WHERE documento_id = $1 AND tipo = '034'",
    )
    .bind(id)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert!(
        nombre.starts_with("ar") && nombre.ends_with(".xml"),
        "{nombre}"
    );

    // Factura aceptada (034): ya no admite notas (LGC15), antes de numerar.
    let r = en
        .post(
            "/v1/notas-credito",
            "nc-034",
            &nota_credito_json(&id.to_string()),
        )
        .await;
    assert_eq!(
        r.estado.as_u16(),
        409,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["codigo"], "factura_aceptada_radian");
    assert!(String::from_utf8_lossy(&r.cuerpo).contains("LGC15"));
    let notas: i64 = fe_store::sqlx::query_scalar(
        "SELECT count(*) FROM fe.documentos WHERE emisor_id = $1 AND clase <> 'factura'",
    )
    .bind(en.emisor_id)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(notas, 0);
    w1.detener().await;
    w2.detener().await;
}

/// Una 034 rechazada por la DIAN no se reemite sola (la revisa el
/// operador): el barrido la excluye.
#[tokio::test]
async fn tacita_rechazada_no_se_reintenta() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let w = en.worker("w-tacita-rech", sin_fallas());
    let (id, _, _) = factura_con_recibo(&en, "tr-1", time::Duration::ZERO).await;
    en.sim.fijar_escenario(Escenario {
        regla_forzada: Some(("LGC14".into(), "Rechazo forzado de la prueba".into())),
        ..Escenario::default()
    });
    adelantar(&en, 10);
    let pool = en.b.migrador.pool().clone();
    en.esperar(Duration::from_secs(30), "034 rechazada", || {
        let pool = pool.clone();
        async move {
            fe_store::sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM fe.eventos_radian
                  WHERE documento_id = $1 AND tipo = '034' AND estado = 'rechazado'",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
                == 1
        }
    })
    .await;
    en.sim.fijar_escenario(Escenario::default());
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(contar_034(&en, id, None).await, 1);
    assert_eq!(en.sim.conteo(Metodo::SendEventUpdateStatus), 1);
    w.detener().await;
}

/// `GetXmlByDocumentKey`: si la factura que tiene la DIAN para el CUFE no
/// es la recibida (CUFE real, contenido alterado), el recibido queda
/// `invalido` y no admite eventos.
#[tokio::test]
async fn buzon_compara_con_la_copia_de_la_dian() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let w = en.worker("w-copia", sin_fallas());
    // Recibida: precio 250000. La DIAN tiene, para el mismo CUFE, otra
    // factura (precio 260000).
    let (recibida, cufe) = factura_proveedor("FP7", emisor(&en.nit));
    let (dian, cufe_dian) =
        factura_proveedor_con("FP7", emisor(&en.nit), &firmador_proveedor(), "260000.00");
    let dian = String::from_utf8(dian).unwrap().replace(&cufe_dian, &cufe);
    en.sim
        .registrar_factura_externa(&cufe, "FP7", dian.as_bytes());
    let (ad, _) = attached_de(&en, &recibida, &cufe, "FP7").await;
    let r = en.post_bytes("/v1/recepcion", "c-1", XML, ad).await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let id = r.json()["id"].as_str().unwrap().to_owned();
    let v = esperar_recibido(&en, &id, "invalido").await;
    assert_eq!(v["codigo_dian"], "xml-distinto");
    assert!(en.sim.conteo(Metodo::GetXmlByDocumentKey) >= 1);
    let r = en
        .post(
            &format!("/v1/recepcion/{id}/eventos"),
            "c-030",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    // Señuelo: la recibida (inflada, firmada válidamente) lleva un
    // `ds:Reference URI=""` con el digest de la copia de la DIAN en otra
    // extensión. El digest recalculado no coincide: `invalido`.
    let (original, inflada, cufe_s) = factura_con_senuelo("FP11", emisor(&en.nit));
    en.sim.registrar_factura_externa(&cufe_s, "FP11", &original);
    let (ad, _) = attached_de(&en, &inflada, &cufe_s, "FP11").await;
    let r = en.post_bytes("/v1/recepcion", "c-senuelo", XML, ad).await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let id_s = r.json()["id"].as_str().unwrap().to_owned();
    let v = esperar_recibido(&en, &id_s, "invalido").await;
    assert_eq!(v["codigo_dian"], "xml-distinto");
    // La misma, con la copia correcta: validada.
    let (ok, cufe2) = attached_proveedor(&en, "FP8").await;
    let r = en.post_bytes("/v1/recepcion", "c-2", XML, ok).await;
    assert_eq!(r.estado.as_u16(), 201);
    let id2 = r.json()["id"].as_str().unwrap().to_owned();
    esperar_recibido(&en, &id2, "validado").await;
    assert_ne!(cufe2, cufe);
    w.detener().await;
}

/// Recibido validado listo para eventos.
async fn recibido_validado(en: &Entorno, numero: &str) -> (String, String) {
    let (ad, cufe) = attached_proveedor(en, numero).await;
    let r = en
        .post_bytes("/v1/recepcion", &format!("rv-{numero}"), XML, ad)
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let id = r.json()["id"].as_str().unwrap().to_owned();
    esperar_recibido(en, &id, "validado").await;
    (id, cufe)
}

/// Envío incierto (timeout con el evento procesado), `GetStatus` dice "no
/// encontrado" (la DIAN aún no lo refleja) y se reenvía: la respuesta
/// `LGC01` ("evento registrado previamente") no es un rechazo; el evento
/// queda `incierto` con `LGC01`, se concilia con `GetStatus` y termina
/// aceptado.
#[tokio::test]
async fn reenvio_tras_incierto_con_lgc01_se_concilia() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let w = en.worker("w-lgc01", sin_fallas());
    let (id, cufe) = recibido_validado(&en, "FP9").await;
    // Primer envío: timeout, pero la "DIAN" lo registra. La verificación
    // con GetStatus dice "no encontrado" y se reenvía: LGC01.
    en.sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(2),
        get_status_no_encontrado: 1,
        ..Escenario::default()
    });
    let r = en
        .post(
            &format!("/v1/recepcion/{id}/eventos"),
            "l-030",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let v = esperar_eventos(&en, &id, 1, "aceptado").await;
    assert!(v["eventos"][0]["codigo_dian"].as_str().is_some());
    assert_eq!(en.sim.eventos_de(&cufe), vec!["030"]);
    // El envío con timeout + el reenvío (respondido LGC01).
    assert_eq!(en.sim.conteo(Metodo::SendEventUpdateStatus), 2);
    let codigo: String = fe_store::sqlx::query_scalar(
        "SELECT evento FROM fe.auditoria WHERE emisor_id = $1 AND tipo = 'radian.estado'
           AND evento LIKE '%incierto%' ORDER BY secuencia LIMIT 1",
    )
    .bind(en.emisor_id)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert!(codigo.contains("LGC01"), "{codigo}");
    let rechazos: i64 = fe_store::sqlx::query_scalar(
        "SELECT count(*) FROM fe.auditoria WHERE emisor_id = $1 AND tipo = 'radian.rechazo'",
    )
    .bind(en.emisor_id)
    .fetch_one(en.b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(rechazos, 0);
    w.detener().await;
}

/// El worker muere después de transmitir el `030` (antes de registrar la
/// respuesta): otro lo retoma, consulta `GetStatus` y no lo reenvía. Luego
/// `032` y `031` (reclamo) de punta a punta.
#[tokio::test]
async fn caida_tras_enviar_evento_y_reclamo() {
    trazas();
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let w0 = en.worker("w-valida", sin_fallas());
    let (id, cufe) = recibido_validado(&en, "FP10").await;
    w0.detener().await;
    let ruta = format!("/v1/recepcion/{id}/eventos");
    let fallas = sin_fallas();
    fallas.tras_dian.store(true, Ordering::SeqCst);
    let w1 = en.worker("w-caido-ev", Arc::clone(&fallas));
    let r = en
        .post(
            &ruta,
            "k-030",
            &serde_json::json!({"tipo": "030", "persona": persona()}),
        )
        .await;
    assert_eq!(r.estado.as_u16(), 201);
    let f = Arc::clone(&fallas);
    en.esperar(Duration::from_secs(20), "caída simulada", || {
        let f = Arc::clone(&f);
        async move { !f.tras_dian.load(Ordering::SeqCst) }
    })
    .await;
    w1.detener().await;
    let w2 = en.worker("w-retoma-ev", sin_fallas());
    esperar_eventos(&en, &id, 1, "aceptado").await;
    assert_eq!(
        en.sim.conteo(Metodo::SendEventUpdateStatus),
        1,
        "sin doble envío"
    );
    for (llave, cuerpo) in [
        (
            "k-032",
            serde_json::json!({"tipo": "032", "persona": persona()}),
        ),
        (
            "k-031",
            serde_json::json!({"tipo": "031", "concepto": "03", "nota": "Faltan unidades"}),
        ),
    ] {
        let r = en.post(&ruta, llave, &cuerpo).await;
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{llave}: {}",
            String::from_utf8_lossy(&r.cuerpo)
        );
    }
    let v = esperar_eventos(&en, &id, 3, "aceptado").await;
    assert_eq!(v["estado_radian"], "reclamada");
    assert_eq!(en.sim.eventos_de(&cufe), vec!["030", "032", "031"]);
    // Tras el reclamo no cabe la aceptación expresa (LGC).
    let r = en
        .post(&ruta, "k-033", &serde_json::json!({"tipo": "033"}))
        .await;
    assert_eq!(r.estado.as_u16(), 409);
    // Validaciones de la solicitud: NIT con guion, textos largos.
    for (llave, cuerpo) in [
        (
            "k-v1",
            serde_json::json!({"tipo": "030", "persona": {
                "tipo_documento": "31", "numero": "900108281-2",
                "nombres": "A", "apellidos": "B"}}),
        ),
        (
            "k-v2",
            serde_json::json!({"tipo": "030", "persona": {
                "tipo_documento": "13", "numero": "123",
                "nombres": "N".repeat(101), "apellidos": "B"}}),
        ),
        (
            "k-v3",
            serde_json::json!({"tipo": "033", "nota": "x".repeat(10_001)}),
        ),
    ] {
        let r = en.post(&ruta, llave, &cuerpo).await;
        assert_eq!(r.estado.as_u16(), 422, "{llave}");
    }
    w2.detener().await;
}
