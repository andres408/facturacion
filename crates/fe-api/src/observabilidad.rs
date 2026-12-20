//! Id de petición, span de `tracing`, log de acceso y métricas.
//!
//! El id lo genera el servidor (UUID v4; no se acepta el del cliente, para
//! no meter texto arbitrario en los logs) y sale en `x-request-id`. El log
//! de acceso solo lleva el id, el método, la **plantilla** de la ruta, el
//! estado y la latencia: nada de la URI, cabeceras, cuerpo ni PII.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::metricas::Metricas;

/// Id de la petición (extensión de la petición).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdPeticion(pub Uuid);

/// Cabecera con el id de la petición.
pub const CABECERA_ID: &str = "x-request-id";

/// Middleware de observabilidad (el más externo).
pub async fn observar(
    State(metricas): State<Arc<Metricas>>,
    mut req: Request,
    next: Next,
) -> Response {
    let id = Uuid::new_v4();
    req.extensions_mut().insert(IdPeticion(id));
    let ruta = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("desconocida", MatchedPath::as_str)
        .to_owned();
    let metodo = req.method().as_str().to_owned();
    let span = tracing::info_span!("peticion", id = %id, metodo = %metodo, ruta = %ruta);
    let inicio = Instant::now();
    let mut r = next.run(req).instrument(span.clone()).await;
    let duracion = inicio.elapsed();
    let estado = r.status().as_u16();
    metricas.observar(&ruta, &metodo, estado, duracion);
    if let Ok(v) = HeaderValue::from_str(&id.to_string()) {
        r.headers_mut().insert(CABECERA_ID, v);
    }
    span.in_scope(|| {
        let ms = u64::try_from(duracion.as_millis()).unwrap_or(u64::MAX);
        if estado >= 500 {
            tracing::warn!(estado, latencia_ms = ms, "petición atendida");
        } else {
            tracing::info!(estado, latencia_ms = ms, "petición atendida");
        }
    });
    r
}
