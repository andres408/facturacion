//! API de punta a punta en proceso contra Postgres real (ver
//! `fe_store::pruebas`), con el firmador de la PKI de prueba y el almacén
//! en memoria: factura, nota que la referencia, consulta, XML con firma y
//! CUFE verificados, idempotencia (también concurrente), falla del almacén
//! después de firmar, alcance por emisor, rango agotado, métricas y logs
//! sin PII.
//!
//! Sin `FE_PG_PRUEBAS_HOST` cada prueba se omite (salvo
//! `FE_PG_PRUEBAS_EXIGIR=1`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod comun;

use std::sync::Arc;

use comun::*;
use fe_api::router_metricas;
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::{ClaveTecnica, PinSoftware};
use fe_store::almacen::{AlmacenObjetos, ErrorAlmacen, Futuro};
use fe_store::auditoria::verificar_cadena;
use fe_store::pruebas::{BdPrueba, bd, nit_aleatorio};
use fe_store::{ClaseDocumento, Store};
use fe_ubl::SecretoCufe;

macro_rules! con_bd {
    () => {
        match bd().await {
            Some(b) => b,
            None => return,
        }
    };
}

struct Entorno {
    b: BdPrueba,
    emisor_id: uuid::Uuid,
    nit_a: String,
}

/// Emisor A con rangos de factura (SETP, 990000000..995000000), NC y ND;
/// emisor B registrado sin rangos.
async fn entorno(b: BdPrueba, hasta_factura: i64) -> (Entorno, String) {
    let nit_a = nit_aleatorio();
    let nit_b = nit_aleatorio();
    let e = b
        .emisor(&nit_a, serde_json::to_value(emisor(&nit_a)).unwrap())
        .await;
    b.emisor(&nit_b, serde_json::to_value(emisor(&nit_b)).unwrap())
        .await;
    b.rango(
        e,
        ClaseDocumento::Factura,
        "SETP",
        990_000_000,
        hasta_factura,
    )
    .await;
    b.rango(e, ClaseDocumento::NotaCredito, "NC", 1, 1000).await;
    b.rango(e, ClaseDocumento::NotaDebito, "ND", 1, 1000).await;
    (
        Entorno {
            b,
            emisor_id: e,
            nit_a,
        },
        nit_b,
    )
}

fn cuerpo(v: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// Simula al worker: la DIAN aceptó el documento.
async fn aceptar(en: &Entorno, id: &str) {
    use fe_store::EstadoDocumento::*;
    let id: uuid::Uuid = id.parse().unwrap();
    en.b.worker
        .transicionar(en.emisor_id, id, Firmado, Enviado, None)
        .await
        .unwrap();
    en.b.worker
        .transicionar(en.emisor_id, id, Enviado, Aceptado, Some("00"))
        .await
        .unwrap();
}

async fn emitir_factura(a: &axum::Router, llave: &str, precio: &str) -> serde_json::Value {
    let r = llamar(
        a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some(llave),
            &cuerpo(&factura_json(precio)),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    r.json()
}

#[tokio::test]
async fn factura_nota_consulta_y_xml_verificado() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let almacen = almacen_memoria();
    let (a, estado) = app(servicios(
        en.b.api.clone(),
        almacen.clone(),
        claves(&en.nit_a, &nit_b),
    ));

    // Factura.
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("fac-1"),
            &cuerpo(&factura_json("100000.00")),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let f = r.json();
    assert_eq!(f["numero"], "SETP990000000");
    assert_eq!(f["estado"], "firmado");
    assert_eq!(f["clase"], "factura");
    let id_f = f["id"].as_str().unwrap().to_owned();
    let cufe_f = f["cufe"].as_str().unwrap().to_owned();
    assert_eq!(cufe_f.len(), 96);
    assert_eq!(
        r.cabecera("location"),
        Some(format!("/v1/documentos/{id_f}").as_str())
    );

    // Consulta.
    let r = llamar(&a, get(&format!("/v1/documentos/{id_f}"), Some(TOKEN_A))).await;
    assert_eq!(r.estado.as_u16(), 200);
    let c = r.json();
    assert_eq!(c["cufe"], cufe_f.as_str());
    assert_eq!(c["estado"], "firmado");
    assert_eq!(c["tipo_documento"], "01");
    assert_eq!(c["totales"]["valor_bruto"], "100000.00");
    assert_eq!(c["totales"]["impuestos"], "19000.00");
    assert_eq!(c["totales"]["total"], "119000.00");
    assert!(c["emitido_en"].as_str().unwrap().ends_with("-05:00"));
    // La consulta no devuelve datos del adquirente.
    assert!(!String::from_utf8_lossy(&r.cuerpo).contains(CEDULA_ADQ));

    // XML: firma XAdES y CUFE verificados de nuevo.
    let r = llamar(
        &a,
        get(&format!("/v1/documentos/{id_f}/xml"), Some(TOKEN_A)),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    assert!(
        r.cabecera("content-type")
            .unwrap()
            .starts_with("application/xml")
    );
    let pki = PkiPruebas::global();
    fe_crypto::xades::verificar_firma(&r.cuerpo, &pki.ancla()).unwrap();
    let clave = ClaveTecnica::nueva(CLAVE_TECNICA.into()).unwrap();
    let verificado = fe_ubl::verificar_cufe(
        std::str::from_utf8(&r.cuerpo).unwrap(),
        SecretoCufe::ClaveTecnica(&clave),
    )
    .unwrap();
    assert_eq!(verificado.as_str(), cufe_f);

    // La factura aún no está aceptada: la nota se rechaza (409) y no
    // consume número.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("nc-0"),
            &cuerpo(&nota_credito_json(&id_f)),
        ),
    )
    .await;
    es_problema(&r, 409, "factura_no_aceptada");
    aceptar(&en, &id_f).await;

    // Nota crédito que referencia la factura por id.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("nc-1"),
            &cuerpo(&nota_credito_json(&id_f)),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let nc = r.json();
    assert_eq!(nc["numero"], "NC1");
    let id_nc = nc["id"].as_str().unwrap().to_owned();
    let r = llamar(
        &a,
        get(&format!("/v1/documentos/{id_nc}/xml"), Some(TOKEN_A)),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    fe_crypto::xades::verificar_firma(&r.cuerpo, &pki.ancla()).unwrap();
    let texto = std::str::from_utf8(&r.cuerpo).unwrap();
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let cude = fe_ubl::verificar_cufe(texto, SecretoCufe::Pin(&pin)).unwrap();
    assert_eq!(cude.as_str(), nc["cufe"].as_str().unwrap());
    assert!(
        texto.contains(&cufe_f),
        "BillingReference con el CUFE de la factura"
    );
    assert!(texto.contains("SETP990000000"));
    let r = llamar(&a, get(&format!("/v1/documentos/{id_nc}"), Some(TOKEN_A))).await;
    assert_eq!(r.json()["referencia_id"], id_f.as_str());
    assert_eq!(r.json()["tipo_documento"], "91");

    // Nota débito.
    let r = llamar(
        &a,
        post(
            "/v1/notas-debito",
            Some(TOKEN_A),
            Some("nd-1"),
            &cuerpo(&nota_debito_json(&id_f)),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["numero"], "ND1");

    // PDF y AttachedDocument: los genera el worker cuando la DIAN acepta;
    // antes, 409 con el estado (aquí la factura sigue `aceptado` a mano sin
    // worker: tampoco existe). Sin fila en `accesos`.
    for recurso in ["pdf", "attached"] {
        let r = llamar(
            &a,
            get(&format!("/v1/documentos/{id_f}/{recurso}"), Some(TOKEN_A)),
        )
        .await;
        es_problema(&r, 409, "representacion_pendiente");
    }

    // Outbox: un evento por documento; auditoría válida (3 emitidos + 2
    // transiciones; las descargas van a `accesos`, fuera de la cadena).
    let (pendientes, _) = en.b.api.resumen_outbox().await.unwrap();
    assert_eq!(pendientes, 3);
    let accesos: i64 = fe_store::sqlx::query_scalar("SELECT count(id) FROM accesos")
        .fetch_one(en.b.api.pool())
        .await
        .unwrap();
    assert_eq!(accesos, 2, "descargas de XML registradas");
    assert_eq!(
        verificar_cadena(en.b.api.pool(), en.emisor_id)
            .await
            .unwrap()
            .eventos,
        5
    );

    // Métricas (listener interno).
    let m = llamar(&router_metricas(estado.clone()), get("/metrics", None)).await;
    let t = String::from_utf8(m.cuerpo).unwrap();
    assert!(t.contains("fe_documentos{estado=\"firmado\"} 2"), "{t}");
    assert!(t.contains("fe_documentos{estado=\"aceptado\"} 1"), "{t}");
    assert!(t.contains("fe_outbox_pendientes 3"));
    assert!(t.contains("fe_api_documentos_emitidos_total{clase=\"factura\"} 1"));
    assert!(t.contains("ruta=\"/v1/facturas\",metodo=\"POST\",codigo=\"201\""));
    assert!(!t.contains(&id_f), "sin identificadores en las etiquetas");

    // /ready con la base migrada.
    assert_eq!(llamar(&a, get("/ready", None)).await.estado.as_u16(), 200);
}

#[tokio::test]
async fn idempotencia_por_api() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let c = cuerpo(&factura_json("2500.00"));
    let r1 = llamar(&a, post("/v1/facturas", Some(TOKEN_A), Some("misma"), &c)).await;
    assert_eq!(r1.estado.as_u16(), 201);
    let r2 = llamar(&a, post("/v1/facturas", Some(TOKEN_A), Some("misma"), &c)).await;
    assert_eq!(r2.estado.as_u16(), 201);
    assert_eq!(r1.cuerpo, r2.cuerpo, "misma respuesta");
    assert_eq!(r2.cabecera("idempotent-replayed"), Some("true"));
    assert!(r1.cabecera("idempotent-replayed").is_none());

    // Misma llave, otro cuerpo: 422.
    let otro = cuerpo(&factura_json("2600.00"));
    let r3 = llamar(
        &a,
        post("/v1/facturas", Some(TOKEN_A), Some("misma"), &otro),
    )
    .await;
    es_problema(&r3, 422, "idempotency_key_reutilizada");
    // Misma llave en otra ruta: también es otra petición.
    let r4 = llamar(
        &a,
        post("/v1/notas-debito", Some(TOKEN_A), Some("misma"), &c),
    )
    .await;
    assert_eq!(r4.estado.as_u16(), 422);

    // Concurrentes con la misma llave: un solo documento, misma respuesta.
    let c2 = cuerpo(&factura_json("3100.00"));
    let mut tareas = Vec::new();
    for _ in 0..8 {
        let a = a.clone();
        let c2 = c2.clone();
        tareas.push(tokio::spawn(async move {
            llamar(
                &a,
                post("/v1/facturas", Some(TOKEN_A), Some("concurrente"), &c2),
            )
            .await
        }));
    }
    let mut cuerpos = std::collections::BTreeSet::new();
    for t in tareas {
        let r = t.await.unwrap();
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{}",
            String::from_utf8_lossy(&r.cuerpo)
        );
        cuerpos.insert(r.cuerpo);
    }
    assert_eq!(cuerpos.len(), 1);
    // Dos facturas en total: "misma" y "concurrente".
    let docs: i64 =
        fe_store::sqlx::query_scalar("SELECT count(*) FROM documentos WHERE emisor_id = $1")
            .bind(en.emisor_id)
            .fetch_one(en.b.api.pool())
            .await
            .unwrap();
    assert_eq!(docs, 2);
}

/// Almacén que siempre falla (MinIO caído).
struct AlmacenCaido;

impl AlmacenObjetos for AlmacenCaido {
    fn guardar<'a>(
        &'a self,
        _: &'a str,
        _: Vec<u8>,
        _: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>> {
        Box::pin(async { Err(ErrorAlmacen::NoDisponible("prueba".into())) })
    }
    fn leer<'a>(&'a self, _: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>> {
        Box::pin(async { Err(ErrorAlmacen::NoDisponible("prueba".into())) })
    }
}

/// Antes (`almacen_caido_revierte_todo_y_no_consume_el_numero`): la subida a
/// MinIO ocurría dentro de la transacción y un almacén caído revertía la
/// emisión con 503. Desde la migración `20261224000001_xml_en_base` la
/// emisión no toca el almacén: el XML queda en la base, pendiente de subir
/// (lo sube el worker, ver `fe-worker/tests/punta_a_punta.rs`), y la
/// descarga lo sirve desde la base. Sin huecos: el número se consume con su
/// documento y su XML.
#[tokio::test]
async fn almacen_caido_no_impide_emitir_y_el_xml_sale_de_la_base() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let c = cuerpo(&factura_json("100.00"));
    let (caida, _) = app(servicios(
        en.b.api.clone(),
        Arc::new(AlmacenCaido),
        claves(&en.nit_a, &nit_b),
    ));
    let r = llamar(
        &caida,
        post("/v1/facturas", Some(TOKEN_A), Some("k-caida"), &c),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["numero"], "SETP990000000");
    let id: uuid::Uuid = r.json()["id"].as_str().unwrap().parse().unwrap();
    let (pendiente, en_base, sha): (bool, bool, Vec<u8>) = fe_store::sqlx::query_as(
        "SELECT subido_en IS NULL, contenido IS NOT NULL, sha256 FROM artefactos
          WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .fetch_one(en.b.api.pool())
    .await
    .unwrap();
    assert!(pendiente && en_base, "pendiente de subir, con sus bytes");
    let n: i64 = fe_store::sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE documento_id = $1 AND evento = 'enviar_dian'",
    )
    .bind(id)
    .fetch_one(en.b.api.pool())
    .await
    .unwrap();
    assert_eq!(n, 1);

    // Con el almacén aún caído, la descarga sale de la base y coincide con
    // el SHA-256 registrado.
    let r = llamar(
        &caida,
        get(&format!("/v1/documentos/{id}/xml"), Some(TOKEN_A)),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &r.cuerpo).as_ref(),
        sha.as_slice()
    );
    fe_crypto::xades::verificar_firma(&r.cuerpo, &PkiPruebas::global().ancla()).unwrap();

    // La misma llave devuelve la misma respuesta; la siguiente factura toma
    // el número siguiente (sin huecos).
    let r = llamar(
        &caida,
        post("/v1/facturas", Some(TOKEN_A), Some("k-caida"), &c),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 201);
    assert_eq!(r.json()["id"], id.to_string().as_str());
    let r = llamar(
        &caida,
        post("/v1/facturas", Some(TOKEN_A), Some("k-caida-2"), &c),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 201);
    assert_eq!(r.json()["numero"], "SETP990000001");
}

#[tokio::test]
async fn alcance_por_emisor() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("a-1"),
            &cuerpo(&factura_json("10.00")),
        ),
    )
    .await;
    let id = r.json()["id"].as_str().unwrap().to_owned();
    // B no ve documentos de A (404, no 403).
    for ruta in [
        format!("/v1/documentos/{id}"),
        format!("/v1/documentos/{id}/xml"),
        format!("/v1/documentos/{id}/pdf"),
        format!("/v1/documentos/{id}/attached"),
    ] {
        es_problema(
            &llamar(&a, get(&ruta, Some(TOKEN_B))).await,
            404,
            "no_encontrado",
        );
    }
    // B no puede referenciar la factura de A.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_B),
            Some("b-1"),
            &cuerpo(&nota_credito_json(&id)),
        ),
    )
    .await;
    assert!(matches!(r.estado.as_u16(), 409 | 422), "{}", r.estado);
    // Cliente con NIT sin emisor registrado: 403.
    let (sin, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, "800000001"),
    ));
    let r = llamar(
        &sin,
        post(
            "/v1/facturas",
            Some(TOKEN_B),
            Some("x"),
            &cuerpo(&factura_json("10.00")),
        ),
    )
    .await;
    es_problema(&r, 403, "prohibido");
}

#[tokio::test]
async fn validacion_de_dominio_y_rango_agotado() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 990_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let mut f = factura_json("100.00");
    f["documento"]["lineas"][0]["cantidad"] = serde_json::json!("-1");
    let r = llamar(
        &a,
        post("/v1/facturas", Some(TOKEN_A), Some("v-1"), &cuerpo(&f)),
    )
    .await;
    es_problema(&r, 422, "validacion");
    assert!(r.json()["detail"].as_str().is_some());

    // Correo del adquirente mal formado: 422 sin repetir el valor (PII).
    let mut f = factura_json("100.00");
    f["adquirente"]["correo"] = serde_json::json!("no-es-correo@@example");
    let r = llamar(
        &a,
        post("/v1/facturas", Some(TOKEN_A), Some("v-2"), &cuerpo(&f)),
    )
    .await;
    es_problema(&r, 422, "validacion");
    assert!(!String::from_utf8_lossy(&r.cuerpo).contains("no-es-correo"));

    // Rango de un solo número.
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("r-1"),
            &cuerpo(&factura_json("1.00")),
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 201);
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("r-2"),
            &cuerpo(&factura_json("1.00")),
        ),
    )
    .await;
    es_problema(&r, 409, "rango_agotado");

    // Nota que referencia una factura inexistente.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("n-x"),
            &cuerpo(&nota_credito_json("00000000-0000-4000-8000-000000000000")),
        ),
    )
    .await;
    es_problema(&r, 422, "validacion");
}

#[tokio::test]
async fn nota_exige_el_mismo_adquirente() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let f = emitir_factura(&a, "f-adq", "100.00").await;
    let id_f = f["id"].as_str().unwrap();
    aceptar(&en, id_f).await;
    let mut nc = nota_credito_json(id_f);
    nc["adquirente"]["identificacion"]["numero"] = serde_json::json!("5550001112");
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("nc-adq"),
            &cuerpo(&nc),
        ),
    )
    .await;
    es_problema(&r, 409, "adquirente_distinto");
    // No consumió número: la siguiente nota válida es NC1.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("nc-ok"),
            &cuerpo(&nota_credito_json(id_f)),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["numero"], "NC1");
}

#[tokio::test]
async fn reintento_idempotente_sin_firmador_ni_vault() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let c = cuerpo(&factura_json("777.00"));
    let r1 = llamar(&a, post("/v1/facturas", Some(TOKEN_A), Some("re-1"), &c)).await;
    assert_eq!(r1.estado.as_u16(), 201);
    // Firmador caído y Vault sin secretos.
    let mut s = servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    );
    s.firmador = None;
    s.secretos = Arc::new(fe_api::secretos::SecretosMemoria::default());
    let (caido, _) = app(s);
    let r2 = llamar(
        &caido,
        post("/v1/facturas", Some(TOKEN_A), Some("re-1"), &c),
    )
    .await;
    assert_eq!(
        r2.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r2.cuerpo)
    );
    assert_eq!(r2.cabecera("idempotent-replayed"), Some("true"));
    assert_eq!(r1.cuerpo, r2.cuerpo);
    // Otra petición con la misma llave: 422, también sin firmador.
    let r3 = llamar(
        &caido,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("re-1"),
            &cuerpo(&factura_json("1.00")),
        ),
    )
    .await;
    es_problema(&r3, 422, "idempotency_key_reutilizada");
    // Una llave nueva sí necesita el firmador.
    let r4 = llamar(
        &caido,
        post("/v1/facturas", Some(TOKEN_A), Some("re-2"), &c),
    )
    .await;
    es_problema(&r4, 503, "no_disponible");
}

/// Almacén en memoria que tarda `retraso` en cada escritura (MinIO lento).
struct AlmacenLento {
    interno: Arc<fe_store::almacen::AlmacenMemoria>,
    retraso: std::time::Duration,
}

impl AlmacenObjetos for AlmacenLento {
    fn guardar<'a>(
        &'a self,
        llave: &'a str,
        datos: Vec<u8>,
        tipo: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>> {
        Box::pin(async move {
            tokio::time::sleep(self.retraso).await;
            self.interno.guardar(llave, datos, tipo).await
        })
    }
    fn leer<'a>(&'a self, llave: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>> {
        self.interno.leer(llave)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
/// Antes de `20261224000001_xml_en_base` un MinIO lento ocupaba los turnos
/// de emisión (la subida iba dentro de la transacción) y las emisiones
/// sobrantes respondían 503. Ahora la emisión no toca el almacén: con MinIO
/// tardando 2 s por escritura, las cinco emisiones concurrentes responden
/// 201 antes de esos 2 s, y lecturas y `/ready` siguen respondiendo.
async fn minio_lento_no_frena_emisiones_ni_lecturas() {
    use std::time::{Duration, Instant};
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let memoria = almacen_memoria();
    // Un documento previo para consultarlo durante la saturación.
    let (rapida, _) = app(servicios(
        en.b.api.clone(),
        memoria.clone(),
        claves(&en.nit_a, &nit_b),
    ));
    let previo = emitir_factura(&rapida, "previo", "10.00").await;
    let id_previo = previo["id"].as_str().unwrap().to_owned();

    // Pool de emisión de 3, 2 turnos de emisión, pool de lecturas de 2.
    let emision = Store::nuevo(
        fe_store::ConfigPg {
            pool_max: 3,
            ..en.b.cfg_api.clone()
        }
        .conectar()
        .await
        .unwrap(),
    );
    let lecturas = Store::nuevo(
        fe_store::ConfigPg {
            pool_max: 2,
            ..en.b.cfg_api.clone()
        }
        .conectar()
        .await
        .unwrap(),
    );
    let mut s = servicios(
        emision,
        Arc::new(AlmacenLento {
            interno: memoria,
            retraso: Duration::from_secs(2),
        }),
        claves(&en.nit_a, &nit_b),
    );
    s.lecturas = lecturas;
    s.emisiones = Arc::new(tokio::sync::Semaphore::new(2));
    s.espera_emision = Duration::from_millis(300);
    s.timeout_almacen = Duration::from_secs(10);
    let (a, _) = app(s);

    let t_emision = Instant::now();
    let mut tareas = Vec::new();
    for i in 0..5 {
        let a = a.clone();
        tareas.push(tokio::spawn(async move {
            llamar(
                &a,
                post(
                    "/v1/facturas",
                    Some(TOKEN_A),
                    Some(&format!("lenta-{i}")),
                    &cuerpo(&factura_json("20.00")),
                ),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Durante las emisiones, lecturas y /ready responden enseguida.
    let t0 = Instant::now();
    let r = llamar(
        &a,
        get(&format!("/v1/documentos/{id_previo}"), Some(TOKEN_A)),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(llamar(&a, get("/ready", None)).await.estado.as_u16(), 200);
    let r = llamar(
        &a,
        get(&format!("/v1/documentos/{id_previo}/xml"), Some(TOKEN_A)),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    assert!(
        t0.elapsed() < Duration::from_millis(1000),
        "{:?}",
        t0.elapsed()
    );

    let mut codigos = Vec::new();
    for t in tareas {
        let r = t.await.unwrap();
        codigos.push(r.estado.as_u16());
    }
    assert_eq!(codigos, vec![201; 5]);
    assert!(
        t_emision.elapsed() < Duration::from_secs(2),
        "la emisión no espera al almacén: {:?}",
        t_emision.elapsed()
    );
}

/// El cliente corta con el número ya asignado y el documento insertado,
/// sin `COMMIT`: se suelta el future y todo se revierte. Antes el corte se
/// provocaba con un MinIO lento; desde `20261224000001_xml_en_base` la
/// emisión no toca el almacén, así que se retiene la cabeza de la cadena de
/// auditoría del emisor (el último paso antes del `COMMIT`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelar_la_emision_no_consume_el_numero() {
    use fe_store::sqlx::Connection as _;
    use std::time::Duration;
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves(&en.nit_a, &nit_b),
    ));
    let mut admin = en.b.conexion_admin().await;
    let mut tx = admin.begin().await.unwrap();
    fe_store::sqlx::query("SELECT 1 FROM fe.auditoria_cadenas WHERE emisor_id = $1 FOR UPDATE")
        .bind(en.emisor_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let corte = tokio::time::timeout(
        Duration::from_millis(800),
        llamar(
            &a,
            post(
                "/v1/facturas",
                Some(TOKEN_A),
                Some("cancelada"),
                &cuerpo(&factura_json("5.00")),
            ),
        ),
    )
    .await;
    assert!(corte.is_err(), "debía cancelarse");
    tx.rollback().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let n: i64 = fe_store::sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM documentos) + (SELECT count(*) FROM artefactos)",
    )
    .fetch_one(en.b.api.pool())
    .await
    .unwrap();
    assert_eq!(n, 0);
    // El número vuelve al rango y la misma llave funciona.
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("cancelada"),
            &cuerpo(&factura_json("5.00")),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["numero"], "SETP990000000");
}

/// Mantiene `Store` en uso (evita advertencias si cambia el arnés).
#[allow(dead_code)]
fn _tipos(_: &Store) {}

fn factura_tipo(tipo: &str) -> Vec<u8> {
    let mut f = factura_json("100000.00");
    f["tipo"] = serde_json::json!(tipo);
    cuerpo(&f)
}

/// Fase 6B: endpoints de contingencia (permiso, idempotencia, auditoría),
/// emisión 03 con el rango de contingencia y transmisión retenida, notas
/// solo al superar el inconveniente, y vuelta a la normalidad tras el restablecimiento.
#[tokio::test]
async fn contingencia_endpoints_emision_03_y_restablecimiento() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    en.b.rango_contingencia(en.emisor_id, "CONT", 1, 100).await;
    let (a, _) = app(servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves_con_operador(&en.nit_a, &nit_b),
    ));
    let estado = |a: axum::Router| async move {
        let r = llamar(&a, get("/v1/contingencia", Some(TOKEN_A))).await;
        assert_eq!(r.estado.as_u16(), 200);
        r.json()
    };
    // Una factura aceptada antes de la contingencia (la nota la referencia:
    // solo se corrigen facturas validadas).
    let previa = emitir_factura(&a, "fn-0", "100000.00").await;
    let id_previa = previa["id"].as_str().unwrap().to_owned();
    aceptar(&en, &id_previa).await;
    let e0 = estado(a.clone()).await;
    assert_eq!(e0["activa"], false);
    assert!(e0["periodo"].is_null());

    // Fuera de contingencia: 03 → 409; 04 nunca desde el ERP → 422.
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("f03"),
            &factura_tipo("03"),
        ),
    )
    .await;
    es_problema(&r, 409, "contingencia_inactiva");
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("f04"),
            &factura_tipo("04"),
        ),
    )
    .await;
    es_problema(&r, 422, "validacion");

    // Activar: solo con permiso, con llave y con un motivo codificado.
    let act = |m: &str| cuerpo(&serde_json::json!({ "motivo": m }));
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_A),
            Some("act-1"),
            &act("falla-firmador"),
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 403);
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            None,
            &act("falla-firmador"),
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 400);
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("act-1"),
            &act("Se cayó el servidor de Juan"),
        ),
    )
    .await;
    es_problema(&r, 422, "validacion");
    let r1 = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("act-1"),
            &act("falla-firmador"),
        ),
    )
    .await;
    assert_eq!(
        r1.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r1.cuerpo)
    );
    let r2 = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("act-1"),
            &act("falla-firmador"),
        ),
    )
    .await;
    assert_eq!(
        (r2.estado, &r2.cuerpo),
        (r1.estado, &r1.cuerpo),
        "repetición idempotente"
    );
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("act-1"),
            &act("otra-cosa"),
        ),
    )
    .await;
    es_problema(&r, 422, "idempotency_key_reutilizada");
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("act-2"),
            &act("falla-firmador"),
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(r.json()["resultado"], "ya_activa");
    let e1 = estado(a.clone()).await;
    assert_eq!(e1["activa"], true);
    assert_eq!(e1["periodo"]["origen"], "manual");
    assert_eq!(e1["periodo"]["motivo"], "falla-firmador");

    // En contingencia: la 01 sale como 03 con el rango de contingencia
    // (el prefijo pedido se ignora) y con transmisión retenida.
    let f = emitir_factura(&a, "fc-1", "100000.00").await;
    assert_eq!(f["numero"], "CONT1");
    assert_eq!(f["contingencia"]["transmision"], "retenida");
    let periodo = e1["periodo"]["id"].as_str().unwrap().to_owned();
    assert_eq!(f["contingencia"]["periodo_id"], periodo.as_str());
    let otra = emitir_factura(&a, "fc-1", "100000.00").await;
    assert_eq!(otra, f, "misma llave, misma respuesta");
    let id_f = f["id"].as_str().unwrap().to_owned();
    let x = llamar(
        &a,
        get(&format!("/v1/documentos/{id_f}/xml"), Some(TOKEN_A)),
    )
    .await;
    let xml = String::from_utf8(x.cuerpo).unwrap();
    assert!(xml.contains("<cbc:InvoiceTypeCode>03</cbc:InvoiceTypeCode>"));
    assert!(xml.contains("schemeName=\"CUDE-SHA384\""));
    assert!(xml.contains("<cbc:DocumentTypeCode>Talonario</cbc:DocumentTypeCode>"));
    assert!(xml.contains("Factura de talonario expedida en contingencia"));
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let cude = fe_ubl::verificar_cufe(&xml, SecretoCufe::Pin(&pin)).unwrap();
    assert_eq!(
        cude.as_str(),
        f["cufe"].as_str().unwrap(),
        "CUDE con el PIN"
    );
    // Exportación: espera al restablecimiento.
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("f02"),
            &factura_tipo("02"),
        ),
    )
    .await;
    es_problema(&r, 409, "exportacion_en_contingencia");
    // Nota crédito: se genera al superar la contingencia (pág. 679).
    let nota = || {
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("nc-1"),
            &cuerpo(&nota_credito_json(&id_previa)),
        )
    };
    let r = llamar(&a, nota()).await;
    es_problema(&r, 409, "nota_en_contingencia");

    // El worker solo ve la entrega del talonario.
    let t =
        en.b.worker
            .reclamar_outbox("w", 10, std::time::Duration::from_secs(30))
            .await
            .unwrap();
    let id_fc: uuid::Uuid = id_f.parse().unwrap();
    let vistos: Vec<_> = t
        .iter()
        .filter(|t| t.documento_id == Some(id_fc))
        .map(|t| (t.documento_id, t.evento))
        .collect();
    assert_eq!(
        vistos,
        vec![(Some(id_fc), fe_store::EventoOutbox::EntregarContingencia)],
        "de lo emitido en contingencia solo la entrega del talonario"
    );
    let e2 = estado(a.clone()).await;
    assert_eq!(e2["documentos"]["retenidos"], 1);

    // Restablecer (solo el operador; idempotente) y volver a lo normal.
    let r = llamar(
        &a,
        post(
            "/v1/contingencia/restablecer",
            Some(TOKEN_A),
            Some("res-1"),
            b"",
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 403);
    let r = llamar(
        &a,
        post(
            "/v1/contingencia/restablecer",
            Some(TOKEN_OP),
            Some("res-1"),
            b"",
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        200,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    let r = llamar(
        &a,
        post(
            "/v1/contingencia/restablecer",
            Some(TOKEN_OP),
            Some("res-1"),
            b"",
        ),
    )
    .await;
    assert_eq!(r.estado.as_u16(), 200, "repetición");
    let r = llamar(
        &a,
        post(
            "/v1/contingencia/restablecer",
            Some(TOKEN_OP),
            Some("res-2"),
            b"",
        ),
    )
    .await;
    es_problema(&r, 409, "contingencia_inactiva");
    let e3 = estado(a.clone()).await;
    assert_eq!(e3["activa"], false);
    assert!(e3["periodo"]["plazo_hasta"].is_string());
    assert_eq!(e3["documentos"]["en_plazo"], 1);
    let normal = emitir_factura(&a, "fn-1", "100000.00").await;
    assert_eq!(normal["numero"], "SETP990000001");
    assert!(normal.get("contingencia").is_none());
    // La nota sale ahora, con la misma llave.
    let r = llamar(&a, nota()).await;
    assert_eq!(
        r.estado.as_u16(),
        201,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.json()["numero"], "NC1");
    assert!(r.json().get("contingencia").is_none());

    // Auditoría encadenada: emisión previa y sus 2 transiciones,
    // activación, 1 emisión, restablecimiento, 2 emisiones.
    let cadena = verificar_cadena(en.b.api.pool(), en.emisor_id)
        .await
        .unwrap();
    assert_eq!(cadena.eventos, 8);
}

/// `FE_CONTINGENCIA_NITS`: la primera emisión abre el periodo (origen
/// `configuracion`) y el restablecimiento se niega mientras siga el NIT.
/// El firmador de carga nunca firma para un emisor de producción.
#[tokio::test]
async fn contingencia_forzada_y_firma_de_carga() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    en.b.rango_contingencia(en.emisor_id, "CONT", 1, 100).await;
    let mut s = servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves_con_operador(&en.nit_a, &nit_b),
    );
    s.contingencia_forzada.insert(en.nit_a.clone());
    let (a, _) = app(s);
    // Una nota no abre el periodo.
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some("ncf-1"),
            &cuerpo(&nota_credito_json("00000000-0000-4000-8000-000000000000")),
        ),
    )
    .await;
    es_problema(&r, 409, "nota_en_contingencia");
    let e = llamar(&a, get("/v1/contingencia", Some(TOKEN_A))).await;
    assert_eq!(e.json()["activa"], false);
    let f = emitir_factura(&a, "ff-1", "100000.00").await;
    assert_eq!(f["numero"], "CONT1");
    let r = llamar(&a, get("/v1/contingencia", Some(TOKEN_A)))
        .await
        .json();
    assert_eq!(r["forzada_por_configuracion"], true);
    assert_eq!(r["periodo"]["origen"], "configuracion");
    let r = llamar(
        &a,
        post(
            "/v1/contingencia/restablecer",
            Some(TOKEN_OP),
            Some("r"),
            b"",
        ),
    )
    .await;
    es_problema(&r, 409, "contingencia_por_configuracion");

    // Firma de carga con un emisor de producción: 503 sin firmar.
    let nit_p = nit_aleatorio();
    en.b.migrador
        .registrar_emisor(&fe_store::NuevoEmisor {
            nit: nit_p.clone(),
            datos: serde_json::to_value(emisor(&nit_p)).unwrap(),
            ambiente: 1,
            secretos_ref: "software-pruebas".into(),
        })
        .await
        .unwrap();
    let mut s = servicios(en.b.api.clone(), almacen_memoria(), claves(&nit_p, &nit_b));
    s.firma_de_carga = true;
    let (a, _) = app(s);
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("p-1"),
            &factura_tipo("01"),
        ),
    )
    .await;
    assert_eq!(
        r.estado.as_u16(),
        503,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
}

/// `FE_CONTINGENCIA_NITS` sin rango de contingencia: 409 que nombra la causa
/// real, sin abrir el periodo.
#[tokio::test]
async fn contingencia_forzada_sin_rango() {
    let b = con_bd!();
    let (en, nit_b) = entorno(b, 995_000_000).await;
    let mut s = servicios(
        en.b.api.clone(),
        almacen_memoria(),
        claves_con_operador(&en.nit_a, &nit_b),
    );
    s.contingencia_forzada.insert(en.nit_a.clone());
    let (a, _) = app(s);
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("fs-1"),
            &factura_tipo("01"),
        ),
    )
    .await;
    es_problema(&r, 409, "sin_rango_contingencia");
    // La activación manual responde lo mismo.
    let r = llamar(
        &a,
        post(
            "/v1/contingencia",
            Some(TOKEN_OP),
            Some("as-1"),
            &cuerpo(&serde_json::json!({ "motivo": "sin-conexion" })),
        ),
    )
    .await;
    es_problema(&r, 409, "sin_rango_contingencia");
    let e = llamar(&a, get("/v1/contingencia", Some(TOKEN_A)))
        .await
        .json();
    assert_eq!(e["activa"], false);
}
