//! Binario `fe-api`.
//!
//! Uso: `fe-api` arranca el servidor; `fe-api --healthcheck` verifica
//! `GET /health` en la IP de `FE_API_BIND` (o `127.0.0.1` si es `0.0.0.0`)
//! y el puerto configurados y sale con código 0 o 1 (pensado
//! para el `healthcheck` de Docker en imágenes distroless sin `curl`).
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use fe_api::{Config, Estado, healthcheck, router, servir};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match Config::desde_entorno() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuración inválida: {e}");
            return ExitCode::from(2);
        }
    };

    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        return match healthcheck(cfg.destino_healthcheck(), Duration::from_secs(3)).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("healthcheck fallido: {e}");
                ExitCode::FAILURE
            }
        };
    }

    iniciar_logs();

    match arrancar(cfg).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fe-api terminó con error");
            ExitCode::FAILURE
        }
    }
}

fn iniciar_logs() {
    let filtro = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filtro)
        .with_current_span(false)
        .with_target(true)
        .init();
}

async fn arrancar(cfg: Config) -> std::io::Result<()> {
    let estado = Estado::default();
    let app = router(&cfg, estado.clone());
    let listener = tokio::net::TcpListener::bind(cfg.direccion()).await?;
    tracing::info!(
        direccion = %listener.local_addr()?,
        limite_cuerpo = cfg.limite_cuerpo,
        timeout_seg = cfg.timeout.as_secs(),
        timeout_cabeceras_seg = cfg.timeout_cabeceras.as_secs(),
        version = env!("CARGO_PKG_VERSION"),
        "fe-api escuchando"
    );
    estado.marcar_listo(true);

    let estado_apagado = estado.clone();
    servir(listener, app, &cfg, async move {
        esperar_senal_apagado().await;
        estado_apagado.marcar_listo(false);
        tracing::info!("señal de apagado recibida; terminando peticiones en curso");
    })
    .await?;
    tracing::info!("fe-api detenido");
    Ok(())
}

/// Espera SIGTERM (Docker/Kubernetes) o Ctrl+C.
async fn esperar_senal_apagado() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "no se pudo escuchar Ctrl+C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let sigterm = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "no se pudo escuchar SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let sigterm = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = sigterm => {},
    }
}
