//! Casos de la API que se resuelven antes de llegar a la base:
//! autenticación, límite de tasa, `Idempotency-Key`, JSON, tamaño de cuerpo,
//! rutas desconocidas, firma no configurada y formato uniforme de errores.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod comun;

use axum::body::Body;
use axum::http::Request;
use comun::*;
use fe_api::limite::LimitadorTasa;
use fe_api::{Config, Estado, router};

fn app_sin_bd() -> axum::Router {
    app(servicios(
        store_sin_bd(),
        almacen_memoria(),
        claves("900373076", "900108281"),
    ))
    .0
}

#[tokio::test]
async fn sin_credencial_o_invalida_da_401_problema() {
    let a = app_sin_bd();
    let r = llamar(&a, post("/v1/facturas", None, Some("k1"), b"{}")).await;
    es_problema(&r, 401, "no_autenticado");
    assert!(
        r.cabecera("www-authenticate")
            .is_some_and(|v| v.starts_with("Bearer"))
    );

    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some("fe_erp-a_00112233445566778899aabbccddeefe"),
            Some("k1"),
            b"{}",
        ),
    )
    .await;
    es_problema(&r, 401, "no_autenticado");

    let mut req = get("/v1/documentos/00000000-0000-4000-8000-000000000001", None);
    req.headers_mut()
        .insert("authorization", format!("Basic {TOKEN_A}").parse().unwrap());
    es_problema(&llamar(&a, req).await, 401, "no_autenticado");
}

#[tokio::test]
async fn idempotency_key_obligatoria_y_valida() {
    let a = app_sin_bd();
    let r = llamar(&a, post("/v1/facturas", Some(TOKEN_A), None, b"{}")).await;
    es_problema(&r, 400, "falta_idempotency_key");
    let r = llamar(
        &a,
        post(
            "/v1/notas-credito",
            Some(TOKEN_A),
            Some(&"x".repeat(256)),
            b"{}",
        ),
    )
    .await;
    es_problema(&r, 400, "idempotency_key_invalida");
}

#[tokio::test]
async fn json_invalido_400_y_campos_desconocidos_422() {
    let a = app_sin_bd();
    let r = llamar(
        &a,
        post("/v1/facturas", Some(TOKEN_A), Some("k"), b"{\"tipo\":"),
    )
    .await;
    es_problema(&r, 400, "json_invalido");
    let mut f = factura_json("100.00");
    f["campo_extra"] = serde_json::json!(1);
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("k"),
            &serde_json::to_vec(&f).unwrap(),
        ),
    )
    .await;
    es_problema(&r, 422, "validacion");
}

#[tokio::test]
async fn cuerpo_demasiado_grande_413_problema() {
    let s = servicios(
        store_sin_bd(),
        almacen_memoria(),
        claves("900373076", "900108281"),
    );
    let estado = Estado::con_servicios(s);
    let cfg = Config {
        limite_cuerpo: 1024,
        ..Config::default()
    };
    let a = router(&cfg, estado);
    let grande = vec![b' '; 4096];
    // Sin Content-Length: el límite se aplica al leer el cuerpo.
    let r = llamar(&a, post("/v1/facturas", Some(TOKEN_A), Some("k"), &grande)).await;
    es_problema(&r, 413, "cuerpo_demasiado_grande");
    // Con Content-Length: se rechaza antes de leer.
    let req = Request::post("/v1/facturas")
        .header("authorization", format!("Bearer {TOKEN_A}"))
        .header("idempotency-key", "k")
        .header("content-length", grande.len().to_string())
        .body(Body::from(grande))
        .unwrap();
    es_problema(&llamar(&a, req).await, 413, "cuerpo_demasiado_grande");
}

#[tokio::test]
async fn ruta_desconocida_y_uuid_invalido_son_problemas() {
    let a = app_sin_bd();
    es_problema(
        &llamar(&a, get("/no-existe", None)).await,
        404,
        "no_encontrado",
    );
    let r = llamar(&a, get("/v1/documentos/no-es-uuid", Some(TOKEN_A))).await;
    es_problema(&r, 400, "peticion_invalida");
    let r = llamar(
        &a,
        Request::delete("/v1/facturas")
            .header("authorization", format!("Bearer {TOKEN_A}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    es_problema(&r, 405, "metodo_no_permitido");
}

#[tokio::test]
async fn limite_de_tasa_por_cliente_429() {
    let mut s = servicios(
        store_sin_bd(),
        almacen_memoria(),
        claves("900373076", "900108281"),
    );
    s.limitador = LimitadorTasa::nuevo(1, 2);
    let (a, _) = app(s);
    for _ in 0..2 {
        // Sin Idempotency-Key: 400, pero cuenta para el límite.
        let r = llamar(&a, post("/v1/facturas", Some(TOKEN_A), None, b"{}")).await;
        assert_eq!(r.estado.as_u16(), 400);
    }
    let r = llamar(&a, post("/v1/facturas", Some(TOKEN_A), None, b"{}")).await;
    es_problema(&r, 429, "demasiadas_peticiones");
    assert!(
        r.cabecera("retry-after")
            .is_some_and(|v| v.parse::<u64>().is_ok_and(|s| s >= 1))
    );
    // Otro cliente no se afecta.
    let r = llamar(&a, post("/v1/facturas", Some(TOKEN_B), None, b"{}")).await;
    assert_eq!(r.estado.as_u16(), 400);
}

#[tokio::test]
async fn fuerza_bruta_limitada_por_origen() {
    let mut s = servicios(
        store_sin_bd(),
        almacen_memoria(),
        claves("900373076", "900108281"),
    );
    s.limitador_anonimo = LimitadorTasa::nuevo(1, 3);
    let (a, _) = app(s);
    for _ in 0..3 {
        es_problema(
            &llamar(&a, get("/v1/documentos/x", None)).await,
            401,
            "no_autenticado",
        );
    }
    es_problema(
        &llamar(&a, get("/v1/documentos/x", None)).await,
        429,
        "demasiadas_peticiones",
    );
}

#[tokio::test]
async fn sin_firmador_503() {
    let mut s = servicios(
        store_sin_bd(),
        almacen_memoria(),
        claves("900373076", "900108281"),
    );
    s.firmador = None;
    let (a, _) = app(s);
    let r = llamar(
        &a,
        post(
            "/v1/facturas",
            Some(TOKEN_A),
            Some("k"),
            &serde_json::to_vec(&factura_json("1.00")).unwrap(),
        ),
    )
    .await;
    es_problema(&r, 503, "no_disponible");
}

#[tokio::test]
async fn sin_servicios_v1_responde_503_y_health_sigue() {
    let estado = Estado::default();
    estado.marcar_listo(true);
    let a = router(&Config::default(), estado);
    es_problema(
        &llamar(&a, get("/v1/documentos/x", Some(TOKEN_A))).await,
        503,
        "no_disponible",
    );
    assert_eq!(llamar(&a, get("/health", None)).await.estado.as_u16(), 200);
}

#[tokio::test]
async fn metrics_no_esta_en_el_router_publico() {
    let a = app_sin_bd();
    assert_eq!(llamar(&a, get("/metrics", None)).await.estado.as_u16(), 404);
}
