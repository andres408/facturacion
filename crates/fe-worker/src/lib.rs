//! `fe-worker`: consume el outbox, envía a la DIAN, reconcilia los envíos
//! inciertos y entrega al adquirente (PDF + `AttachedDocument` por correo).
//!
//! - Bucle: reclama hasta `concurrencia` eventos libres
//!   (`FOR UPDATE SKIP LOCKED` + lease), los procesa en tareas
//!   independientes ([`procesar`]) y vuelve a sondear. Varios procesos
//!   pueden correr a la vez: el lease y el fencing de `abrir_trabajo`
//!   garantizan que cada evento lo registra uno solo.
//! - Purga periódica de llaves de idempotencia vencidas.
//! - Apagado ordenado: deja de reclamar, espera a las tareas en curso
//!   (`gracia`) y aborta las restantes (sus leases vencen y otro worker las
//!   retoma sin reenviar: ver [`procesar`]).
//! - `/health` y `/metrics` en un puerto interno ([`http`], [`metricas`]).
//!
//! Logs: solo CUFE, NIT del emisor, estado y código de error; nunca XML,
//! correos ni datos del adquirente.
#![forbid(unsafe_code)]

pub mod config;
pub mod correo;
pub mod http;
pub mod metricas;
pub mod procesar;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fe_store::Store;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::Parametros;
use crate::metricas::Metricas;
use crate::procesar::Contexto;

/// Ejecuta el bucle hasta que `apagado` se completa. Con `contexto`
/// `None` solo hace mantenimiento (purga, latido).
pub async fn ejecutar<F>(
    store: Store,
    metricas: Arc<Metricas>,
    contexto: Option<Arc<Contexto>>,
    p: &Parametros,
    apagado: F,
) where
    F: Future<Output = ()>,
{
    let semaforo = Arc::new(Semaphore::new(p.concurrencia.max(1)));
    let mut tareas: JoinSet<()> = JoinSet::new();
    let mut ultima_purga: Option<Instant> = None;
    tokio::pin!(apagado);
    loop {
        metricas.latir();
        while let Some(r) = tareas.try_join_next() {
            if let Err(e) = r {
                tracing::error!(error = %e, "tarea del worker terminó con pánico");
            }
        }
        if ultima_purga.is_none_or(|t| t.elapsed() >= p.purga) {
            match store.purgar_idempotencia().await {
                Ok(n) => {
                    ultima_purga = Some(Instant::now());
                    if n > 0 {
                        tracing::info!(purgadas = n, "llaves de idempotencia vencidas purgadas");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "no se pudo purgar idempotencia"),
            }
        }
        let mut reclamados = 0usize;
        if let Some(ctx) = &contexto {
            let libres = semaforo.available_permits();
            if libres > 0 {
                match store
                    .reclamar_outbox(&ctx.id_worker, i64::try_from(libres).unwrap_or(1), p.lease)
                    .await
                {
                    Ok(trabajos) => {
                        reclamados = trabajos.len();
                        for t in trabajos {
                            let Ok(permiso) = Arc::clone(&semaforo).acquire_owned().await else {
                                break;
                            };
                            let c = Arc::clone(ctx);
                            tareas.spawn(async move {
                                let _permiso = permiso;
                                c.procesar(&t).await;
                            });
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "no se pudo reclamar del outbox"),
                }
            }
        }
        let espera = if reclamados > 0 && semaforo.available_permits() > 0 {
            Duration::ZERO
        } else {
            p.sondeo
        };
        tokio::select! {
            () = &mut apagado => break,
            () = tokio::time::sleep(espera) => {}
            Some(_) = tareas.join_next(), if !tareas.is_empty() => {}
        }
    }
    tracing::info!(
        en_curso = tareas.len(),
        "apagado: se espera a las tareas en curso"
    );
    let fin = tokio::time::timeout(p.gracia, async {
        while tareas.join_next().await.is_some() {}
    })
    .await;
    if fin.is_err() {
        tracing::warn!(
            abortadas = tareas.len(),
            "apagado: tareas abortadas; sus leases vencerán"
        );
        tareas.abort_all();
        while tareas.join_next().await.is_some() {}
    }
}
