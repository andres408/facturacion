//! Binario `fe-worker`.
//!
//! Consumirá el outbox (`SELECT … FOR UPDATE SKIP LOCKED`), enviará a la DIAN
//! y entregará al adquirente. En la Fase 0 es un bucle `tokio` mínimo que
//! registra que arrancó, emite un latido periódico y se apaga de forma
//! ordenada con SIGTERM o Ctrl+C.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use tracing_subscriber::EnvFilter;

/// Intervalo por defecto del latido del bucle, en segundos.
const LATIDO_POR_DEFECTO_SEG: u64 = 30;

#[tokio::main]
async fn main() -> ExitCode {
    let filtro = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filtro)
        .with_current_span(false)
        .init();

    let latido = match intervalo_latido(std::env::var("FE_WORKER_TICK_SECS").ok().as_deref()) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "configuración inválida");
            return ExitCode::from(2);
        }
    };

    tracing::info!(
        latido_seg = latido.as_secs(),
        version = env!("CARGO_PKG_VERSION"),
        "fe-worker arrancado"
    );
    bucle(latido, esperar_senal_apagado()).await;
    tracing::info!("fe-worker detenido");
    ExitCode::SUCCESS
}

/// Interpreta `FE_WORKER_TICK_SECS`; `None` usa el valor por defecto.
fn intervalo_latido(valor: Option<&str>) -> Result<Duration, String> {
    match valor {
        None => Ok(Duration::from_secs(LATIDO_POR_DEFECTO_SEG)),
        Some(v) => match v.parse::<u64>() {
            Ok(0) | Err(_) => Err("FE_WORKER_TICK_SECS debe ser un entero mayor que 0".into()),
            Ok(s) => Ok(Duration::from_secs(s)),
        },
    }
}

/// Bucle principal: ejecuta un ciclo por latido hasta que `apagado` se completa.
/// Devuelve el número de ciclos ejecutados.
async fn bucle<F>(latido: Duration, apagado: F) -> u64
where
    F: std::future::Future<Output = ()>,
{
    let mut intervalo = tokio::time::interval(latido);
    intervalo.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(apagado);
    let mut ciclos: u64 = 0;
    loop {
        tokio::select! {
            () = &mut apagado => {
                tracing::info!(ciclos, "señal de apagado recibida");
                return ciclos;
            }
            _ = intervalo.tick() => {
                ciclos = ciclos.saturating_add(1);
                tracing::debug!(ciclos, "latido del worker");
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latido_por_defecto_y_validacion() {
        assert_eq!(
            intervalo_latido(None).unwrap(),
            Duration::from_secs(LATIDO_POR_DEFECTO_SEG)
        );
        assert_eq!(intervalo_latido(Some("5")).unwrap(), Duration::from_secs(5));
        assert!(intervalo_latido(Some("0")).is_err());
        assert!(intervalo_latido(Some("abc")).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn bucle_termina_al_recibir_apagado() {
        let apagado = tokio::time::sleep(Duration::from_millis(2500));
        let ciclos = bucle(Duration::from_secs(1), apagado).await;
        // Ticks en t=0, 1 s y 2 s antes del apagado a los 2,5 s.
        assert_eq!(ciclos, 3);
    }
}
