//! Binario `fe-worker` (ver la documentación del crate y [`fe_worker::config`]).
//!
//! `fe-worker --healthcheck`: `GET /health` al puerto interno (para el
//! `HEALTHCHECK` de una imagen sin shell).
//!
//! `fe-worker fallidos [limite]` y `fe-worker reencolar <id>`: operador
//! (ver [`fe_worker::admin`]).
#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use fe_store::Store;
use fe_worker::config::{Config, config_pg, direccion_http};
use fe_worker::metricas::Metricas;
use fe_worker::procesar::Contexto;
use tracing_subscriber::EnvFilter;

fn entorno(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

/// El asignador de musl serializa los hilos; ver `Cargo.toml`.
#[global_allocator]
static ASIGNADOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        let destino = match direccion_http(&entorno) {
            Ok(d) if d.ip().is_unspecified() => SocketAddr::from((Ipv4Addr::LOCALHOST, d.port())),
            Ok(d) => d,
            Err(_) => return ExitCode::FAILURE,
        };
        return match fe_worker::http::healthcheck(destino, Duration::from_secs(3)).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(sub) = args.first().map(String::as_str)
        && matches!(sub, "fallidos" | "reencolar" | "auditoria")
    {
        return operador(sub, args.get(1).map(String::as_str)).await;
    }

    let filtro = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filtro)
        .with_current_span(false)
        .init();

    // Prueba de carga: simulador DIAN en proceso (vive hasta el final).
    #[cfg(feature = "carga")]
    let (_simulador, dian) = if entorno("FE_DIAN").as_deref() == Some("simulador") {
        match fe_worker::carga::simulador(&entorno).await {
            Ok((s, d, a)) => (Some(s), Some((d, a))),
            Err(e) => {
                tracing::error!(error = %e, "configuración inválida");
                return ExitCode::from(2);
            }
        }
    } else {
        (None, None)
    };
    #[cfg(not(feature = "carga"))]
    let dian = None;
    let config = match Config::desde_con_dian(&entorno, dian) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "configuración inválida");
            return ExitCode::from(2);
        }
    };
    let store = Store::nuevo(config.pg.pool_perezoso());
    let metricas = Arc::new(Metricas::default());
    let p = config.parametros.clone();

    let escucha = match tokio::net::TcpListener::bind(config.http).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "no se pudo abrir el puerto de /health");
            return ExitCode::from(2);
        }
    };
    let app = fe_worker::http::router(Arc::clone(&metricas), store.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(escucha, app).await {
            tracing::error!(error = %e, "servidor de /health detenido");
        }
    });

    let almacen = config.almacen;
    let contexto = config
        .procesamiento
        .zip(almacen.clone())
        .map(|(c, almacen)| {
            Arc::new(Contexto {
                store: store.clone(),
                almacen,
                pii: c.pii,
                metricas: Arc::clone(&metricas),
                procesamiento: c.procesamiento,
                reglas: c.reglas,
                id_worker: p.id_worker.clone(),
                lease: Some(p.lease),
                radian: c.radian,
                #[cfg(feature = "pruebas")]
                fallas: Arc::default(),
            })
        });
    if contexto.is_none() {
        tracing::warn!(
            "FE_DIAN=ninguno: el worker no procesa el outbox (solo mantenimiento y subida del XML)"
        );
    }
    tracing::info!(
        concurrencia = p.concurrencia,
        lease_seg = p.lease.as_secs(),
        procesa = contexto.is_some(),
        version = env!("CARGO_PKG_VERSION"),
        "fe-worker arrancado"
    );
    if almacen.is_none() {
        tracing::warn!("sin FE_S3_ENDPOINT: los XML emitidos no se suben al almacén");
    }
    fe_worker::ejecutar_con_almacen(
        store,
        metricas,
        contexto,
        almacen,
        &p,
        esperar_senal_apagado(),
    )
    .await;
    tracing::info!("fe-worker detenido");
    ExitCode::SUCCESS
}

/// Subcomandos del operador: salida en texto a stdout, errores a stderr.
async fn operador(sub: &str, arg: Option<&str>) -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::new("warn"))
        .with_writer(std::io::stderr)
        .init();
    let pg = match config_pg(&entorno) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuración inválida: {e}");
            return ExitCode::from(2);
        }
    };
    let store = Store::nuevo(pg.pool_perezoso());
    let r = match sub {
        "fallidos" => {
            let limite = arg.and_then(|a| a.parse().ok()).unwrap_or(100);
            fe_worker::admin::fallidos(&store, limite).await
        }
        "auditoria" => fe_worker::admin::auditoria(&store).await,
        _ => match arg.and_then(|a| a.parse::<i64>().ok()) {
            Some(id) => {
                let quien = entorno("FE_OPERADOR").unwrap_or_else(|| "cli".into());
                fe_worker::admin::reencolar(&store, id, &quien).await
            }
            None => Err("uso: fe-worker reencolar <id>".into()),
        },
    };
    match r {
        Ok(t) => {
            println!("{}", t.trim_end());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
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
