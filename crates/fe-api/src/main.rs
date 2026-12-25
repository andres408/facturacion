//! Binario `fe-api`.
//!
//! Uso:
//! - `fe-api` arranca el servidor (y, con `FE_API_METRICS_BIND`, el
//!   listener interno de `/metrics`).
//! - `fe-api --healthcheck` verifica `GET /health` en la IP de
//!   `FE_API_BIND` (o `127.0.0.1` si es `0.0.0.0`) y el puerto configurados
//!   y sale con código 0 o 1 (pensado para el `healthcheck` de Docker en
//!   imágenes distroless sin `curl`).
//! - `fe-api --migrar` prepara los roles de Postgres y aplica las
//!   migraciones (un solo uso por despliegue; ver
//!   `fe_api::servicios::ConfigMigracion`). Es el único modo que usa
//!   credenciales de administrador.
//! - `fe-api admin …` administra emisores y rangos de numeración con el rol
//!   `fe_migrador` (ver [`fe_api::admin`]).
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::time::Duration;

use fe_api::servicios::{ConfigMigracion, Servicios};
use fe_api::{Config, Estado, healthcheck, router, router_metricas, servir};
use tracing_subscriber::EnvFilter;

/// El asignador de musl serializa los hilos; ver `Cargo.toml`.
#[global_allocator]
static ASIGNADOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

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

    if std::env::args().nth(1).as_deref() == Some("admin") {
        return fe_api::admin::ejecutar(std::env::args_os().skip(1)).await;
    }

    iniciar_logs();

    if std::env::args().nth(1).as_deref() == Some("--migrar") {
        return match migrar().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "migración fallida");
                ExitCode::FAILURE
            }
        };
    }

    let buscar = |k: &str| std::env::var(k).ok();
    let estado = if Servicios::configurado(&buscar) {
        match Servicios::desde(&buscar) {
            Ok(s) => Estado::con_servicios(s),
            Err(e) => {
                eprintln!("configuración inválida: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        tracing::warn!("sin FE_PG_HOST: solo /health y /ready");
        Estado::default()
    };

    match arrancar(cfg, estado).await {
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

async fn migrar() -> Result<(), String> {
    let c = ConfigMigracion::desde(&|k: &str| std::env::var(k).ok())?;
    fe_store::bootstrap::preparar_roles(
        &c.admin,
        &fe_store::bootstrap::ClavesRoles {
            migrador: &c.clave_migrador,
            api: &c.clave_api,
            worker: &c.clave_worker,
            respaldo: c.clave_respaldo.as_ref(),
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    fe_store::bootstrap::migrar(&c.migrador)
        .await
        .map_err(|e| e.to_string())
}

async fn arrancar(cfg: Config, estado: Estado) -> std::io::Result<()> {
    let app = router(&cfg, estado.clone());
    let (tx_metricas, rx_metricas) = tokio::sync::watch::channel(false);
    let metricas = match cfg.metricas.clone() {
        Some(dir) => {
            // Con un nombre, se resuelve y se escucha en esa dirección (en el
            // compose, solo la IP de la red backend).
            let l = tokio::net::TcpListener::bind(dir.as_str()).await?;
            tracing::info!(direccion = %l.local_addr()?, "métricas escuchando (solo red interna)");
            let app_m = router_metricas(estado.clone());
            let cfg_m = cfg.clone();
            let mut rx = rx_metricas;
            Some(tokio::spawn(async move {
                let apagado = async move {
                    let _ = rx.wait_for(|v| *v).await;
                };
                if let Err(e) = servir(l, app_m, &cfg_m, apagado).await {
                    tracing::error!(error = %e, "listener de métricas terminó con error");
                }
            }))
        }
        None => None,
    };
    let listener = tokio::net::TcpListener::bind(cfg.direccion()).await?;
    tracing::info!(
        direccion = %listener.local_addr()?,
        limite_cuerpo = cfg.limite_cuerpo,
        timeout_seg = cfg.timeout.as_secs(),
        timeout_cabeceras_seg = cfg.timeout_cabeceras.as_secs(),
        max_conexiones = cfg.max_conexiones,
        con_servicios = estado.servicios.is_some(),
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
    let _ = tx_metricas.send(true);
    if let Some(t) = metricas {
        let _ = t.await;
    }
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
