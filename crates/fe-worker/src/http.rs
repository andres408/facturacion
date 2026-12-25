//! `/health` y `/metrics` del worker, en un puerto interno (sin publicar).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use fe_store::Store;

use crate::metricas::Metricas;

/// Máximo sin latido para considerarse vivo.
pub const MAX_SIN_LATIDO: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Estado {
    metricas: Arc<Metricas>,
    store: Store,
}

async fn health(State(e): State<Estado>) -> impl IntoResponse {
    if e.metricas.vivo(MAX_SIN_LATIDO) {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "bucle detenido")
    }
}

async fn metrics(State(e): State<Estado>) -> impl IntoResponse {
    let backlog = tokio::time::timeout(Duration::from_secs(2), e.store.resumen_outbox())
        .await
        .ok()
        .and_then(Result::ok);
    let fallidos = tokio::time::timeout(Duration::from_secs(2), e.store.fallidos_por_evento())
        .await
        .ok()
        .and_then(Result::ok)
        .map(|v| {
            v.into_iter()
                .map(|(ev, n)| (ev.as_str(), n))
                .collect::<Vec<_>>()
        });
    let hoy = time::OffsetDateTime::now_utc()
        .to_offset(fe_domain::OFFSET_COLOMBIA)
        .date();
    let mut texto = e.metricas.texto(backlog, fallidos.as_deref());
    if let Ok(Ok(r)) =
        tokio::time::timeout(Duration::from_secs(2), e.store.rangos_por_renovar(hoy)).await
    {
        texto.push_str(&crate::metricas::texto_rangos(r));
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], texto)
}

/// Router de `/health` y `/metrics`.
pub fn router(metricas: Arc<Metricas>, store: Store) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .with_state(Estado { metricas, store })
}

/// `--healthcheck`: `GET /health` a `destino`; `Ok` con 200.
///
/// # Errors
/// Mensaje corto.
pub async fn healthcheck(destino: SocketAddr, limite: Duration) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let intento = async {
        let mut conn = tokio::net::TcpStream::connect(destino)
            .await
            .map_err(|e| format!("conexión fallida: {e}"))?;
        conn.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("escritura fallida: {e}"))?;
        let mut buf = [0u8; 64];
        let mut leidos = 0;
        while leidos < 12 {
            let n = conn
                .read(&mut buf[leidos..])
                .await
                .map_err(|e| format!("lectura fallida: {e}"))?;
            if n == 0 {
                break;
            }
            leidos += n;
        }
        if buf[..leidos].starts_with(b"HTTP/1.1 200") {
            Ok(())
        } else {
            Err("respuesta distinta de 200".to_string())
        }
    };
    tokio::time::timeout(limite, intento)
        .await
        .map_err(|_| "timeout".to_string())?
}
