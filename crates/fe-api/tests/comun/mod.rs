//! Utilidades de las pruebas de `fe-api`.
//!
//! **Secretos:** tokens, PIN, clave técnica y llave PII son valores
//! ficticios de prueba; la firma usa la PKI de prueba en memoria de
//! `fe-crypto` (feature `pruebas`).
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use fe_api::autenticacion::{ClavesApi, hash_token};
use fe_api::limite::LimitadorTasa;
use fe_api::secretos::SecretosMemoria;
use fe_api::servicios::Servicios;
use fe_api::{Config, Estado, router};
use fe_crypto::Signer;
use fe_crypto::pruebas::PkiPruebas;
use fe_domain::catalogos::{
    CodigoMedioPago, Departamento, FormaPago, Municipio, Pais, RegimenTributario,
    ResponsabilidadFiscal, TipoDocumentoIdentidad, TipoOrganizacion, Tributo, UnidadMedida,
};
use fe_domain::{
    Cuerpo, Direccion, Identificacion, Impuesto, Linea, MedioPago, Tarifa, Tercero, calcular_dv,
};
use fe_store::Store;
use fe_store::almacen::{AlmacenMemoria, AlmacenObjetos};
use fe_store::pii::ClavePii;
use rust_decimal::Decimal;
use secrecy::SecretString;
use tower::ServiceExt as _;

/// Token ficticio del cliente A.
pub const TOKEN_A: &str = "fe_erp-a_00112233445566778899aabbccddeeff";
/// Token ficticio del cliente B.
pub const TOKEN_B: &str = "fe_erp-b_ffeeddccbbaa99887766554433221100";
/// PIN ficticio.
pub const PIN: &str = "75315";
/// Clave técnica ficticia.
pub const CLAVE_TECNICA: &str = "clave-tecnica-ficticia-api";
/// SoftwareID ficticio.
pub const SOFTWARE_ID: &str = "00000000-0000-4000-8000-0000000000aa";

/// Datos personales ficticios del adquirente (no deben salir en logs).
pub const NOMBRE_ADQ: &str = "Zacarías Prueba Ñandú";
/// Correo ficticio.
pub const CORREO_ADQ: &str = "zacarias.prueba@example.com";
/// Cédula ficticia.
pub const CEDULA_ADQ: &str = "1098765432";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn claves(nit_a: &str, nit_b: &str) -> ClavesApi {
    ClavesApi::analizar(&format!(
        "erp-a {nit_a} {}\nerp-b {nit_b} {}\n",
        hex(&hash_token(TOKEN_A)),
        hex(&hash_token(TOKEN_B))
    ))
    .unwrap()
}

/// Token ficticio del operador del emisor A (permiso `contingencia`).
pub const TOKEN_OP: &str = "fe_ops-a_0f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// Como [`claves`], más el operador de A con permiso `contingencia`.
pub fn claves_con_operador(nit_a: &str, nit_b: &str) -> ClavesApi {
    ClavesApi::analizar(&format!(
        "erp-a {nit_a} {}\nerp-b {nit_b} {}\nops-a {nit_a} {} contingencia\n",
        hex(&hash_token(TOKEN_A)),
        hex(&hash_token(TOKEN_B)),
        hex(&hash_token(TOKEN_OP))
    ))
    .unwrap()
}

pub fn nit(n: &str) -> Identificacion {
    Identificacion::nueva(
        TipoDocumentoIdentidad::Nit,
        n,
        Some(calcular_dv(n).unwrap()),
    )
    .unwrap()
}

pub fn emisor(n: &str) -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit(n),
        razon_social: "Emisor de Pruebas S.A.S.".into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![ResponsabilidadFiscal::GranContribuyente],
        direccion: Some(Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("11").ok(),
            municipio: Municipio::try_from("11001").ok(),
            linea: "Cra. 7 # 12-34".into(),
            codigo_postal: Some("110111".into()),
        }),
        correo: None,
    }
}

pub fn adquirente() -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaNatural,
        identificacion: Identificacion::nueva(
            TipoDocumentoIdentidad::CedulaCiudadania,
            CEDULA_ADQ,
            None,
        )
        .unwrap(),
        razon_social: NOMBRE_ADQ.into(),
        regimen: RegimenTributario::NoAplica,
        responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
        direccion: None,
        correo: Some(CORREO_ADQ.into()),
    }
}

pub fn cuerpo(precio: &str) -> Cuerpo {
    Cuerpo {
        lineas: vec![Linea {
            descripcion: "Servicio de prueba".into(),
            cantidad: Decimal::ONE,
            unidad: UnidadMedida::UNIDAD,
            precio_unitario: Decimal::from_str(precio).unwrap(),
            descuentos_cargos: vec![],
            impuestos: vec![Impuesto {
                tributo: Tributo::Iva,
                tarifa: Tarifa::Porcentaje(Decimal::from(19)),
                base_gravable: None,
            }],
            muestra_gratis: None,
        }],
        ..Cuerpo::default()
    }
}

pub fn contado() -> MedioPago {
    MedioPago {
        forma: FormaPago::Contado,
        medio: CodigoMedioPago::try_from("10").unwrap(),
        vencimiento: None,
    }
}

pub fn factura_json(precio: &str) -> serde_json::Value {
    serde_json::json!({
        "tipo": "01",
        "operacion": "10",
        "prefijo": "SETP",
        "adquirente": adquirente(),
        "medios_pago": [contado()],
        "notas": ["Factura de prueba de la API"],
        "documento": cuerpo(precio),
    })
}

pub fn nota_credito_json(factura_id: &str) -> serde_json::Value {
    serde_json::json!({
        "operacion": "20",
        "concepto": "2",
        "referencia": { "documento_id": factura_id },
        "adquirente": adquirente(),
        "medios_pago": [contado()],
        "documento": cuerpo("100000.00"),
    })
}

pub fn nota_debito_json(factura_id: &str) -> serde_json::Value {
    serde_json::json!({
        "operacion": "30",
        "concepto": "1",
        "referencia": { "documento_id": factura_id },
        "adquirente": adquirente(),
        "medios_pago": [contado()],
        "documento": cuerpo("5000.00"),
    })
}

pub fn firmador() -> Arc<dyn Signer> {
    let pki = PkiPruebas::global();
    Arc::new(pki.firmador(&pki.vigente).unwrap())
}

pub fn secretos() -> SecretosMemoria {
    SecretosMemoria::default()
        .con_software("software-pruebas", SOFTWARE_ID, PIN)
        .con_clave("rango-pruebas", CLAVE_TECNICA)
}

pub fn clave_pii() -> ClavePii {
    ClavePii::desde_hex(1, &SecretString::from("5a".repeat(32))).unwrap()
}

pub fn servicios(store: Store, almacen: Arc<dyn AlmacenObjetos>, claves: ClavesApi) -> Servicios {
    Servicios {
        lecturas: store.clone(),
        store,
        emisiones: Arc::new(tokio::sync::Semaphore::new(8)),
        espera_emision: Duration::from_secs(5),
        almacen,
        firmador: Some(firmador()),
        secretos: Arc::new(secretos()),
        claves,
        pii: Arc::new(clave_pii()),
        limitador: LimitadorTasa::nuevo(1000, 1000),
        limitador_anonimo: LimitadorTasa::nuevo(1000, 1000),
        vigencia_idempotencia: Duration::from_secs(3600),
        timeout_almacen: Duration::from_secs(5),
        anclas_recepcion: Some(Arc::new(fe_api::servicios::AnclasRecepcion::fijas(
            fe_crypto::pruebas::PkiPruebas::global().ancla(),
        ))),
        plazos: fe_domain::radian::Plazos::default(),
        contingencia_forzada: std::collections::HashSet::new(),
        firma_de_carga: false,
    }
}

/// Store sin base (pool perezoso hacia un host inexistente): para pruebas
/// que nunca llegan a la base.
pub fn store_sin_bd() -> Store {
    let c = fe_store::ConfigPg::nueva("host-inexistente.invalid", "x", "fe_api", None);
    Store::nuevo(c.pool_perezoso())
}

pub fn app(s: Servicios) -> (Router, Estado) {
    let estado = Estado::con_servicios(s);
    estado.marcar_listo(true);
    (router(&Config::default(), estado.clone()), estado)
}

pub fn almacen_memoria() -> Arc<AlmacenMemoria> {
    Arc::new(AlmacenMemoria::nuevo())
}

pub struct Resp {
    pub estado: StatusCode,
    pub cabeceras: HeaderMap,
    pub cuerpo: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.cuerpo).unwrap_or(serde_json::Value::Null)
    }

    pub fn cabecera(&self, n: &str) -> Option<&str> {
        self.cabeceras.get(n).and_then(|v| v.to_str().ok())
    }
}

pub async fn llamar(app: &Router, req: Request<Body>) -> Resp {
    let r = app.clone().oneshot(req).await.unwrap();
    let estado = r.status();
    let cabeceras = r.headers().clone();
    let cuerpo = to_bytes(r.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    Resp {
        estado,
        cabeceras,
        cuerpo,
    }
}

pub fn post(ruta: &str, token: Option<&str>, llave: Option<&str>, cuerpo: &[u8]) -> Request<Body> {
    let mut b = Request::post(ruta).header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    if let Some(l) = llave {
        b = b.header("idempotency-key", l);
    }
    b.body(Body::from(cuerpo.to_vec())).unwrap()
}

pub fn get(ruta: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::get(ruta);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

/// Comprueba que la respuesta sea un problema RFC 9457 con `codigo`.
pub fn es_problema(r: &Resp, estado: u16, codigo: &str) {
    assert_eq!(
        r.estado.as_u16(),
        estado,
        "{}",
        String::from_utf8_lossy(&r.cuerpo)
    );
    assert_eq!(r.cabecera("content-type"), Some("application/problem+json"));
    let j = r.json();
    assert_eq!(j["status"], estado);
    assert_eq!(j["codigo"], codigo, "{j}");
    assert!(j["request_id"].is_string());
    assert_eq!(r.cabecera("x-request-id"), j["request_id"].as_str());
}
