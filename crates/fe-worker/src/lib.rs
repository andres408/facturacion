//! `fe-worker`: consume el outbox, envía a la DIAN, reconcilia los envíos
//! inciertos y entrega al adquirente (PDF + `AttachedDocument` por correo).
//!
//! - Bucle: reclama hasta `concurrencia` eventos libres
//!   (`FOR UPDATE SKIP LOCKED` + lease), los procesa en tareas
//!   independientes ([`procesar`]) y vuelve a sondear. Varios procesos
//!   pueden correr a la vez: el lease y el fencing de `abrir_trabajo`
//!   garantizan que cada evento lo registra uno solo.
//! - Purga periódica de llaves de idempotencia vencidas.
//! - Barrido periódico de la aceptación tácita (`034`, Fase 6A): encola
//!   `aceptacion_tacita` para facturas con `032` y plazo vencido
//!   ([`procesar::radian`]). También envía los eventos RADIAN
//!   (`enviar_evento`) y verifica los documentos del buzón
//!   (`validar_recibido`).
//! - Apagado ordenado: deja de reclamar, espera a las tareas en curso
//!   (`gracia`); las que no terminan se cancelan y **se suelta su lease**
//!   ([`Store::liberar_lease`]) para que otro worker las retome enseguida
//!   (sin reenviar a ciegas: ver [`procesar`]). Una tarea que termina con
//!   pánico se registra como error y su lease también se suelta.
//! - Los eventos que agotan sus intentos quedan `fallido` con un log de
//!   error; se ven en `fe_outbox_fallidos{evento}` y se reencolan con
//!   `fe-worker reencolar <id>` ([`admin`]).
//! - `/health` y `/metrics` en un puerto interno ([`http`], [`metricas`]).
//!
//! Logs: solo CUFE, NIT del emisor, estado y código de error; nunca XML,
//! correos ni datos del adquirente.
#![forbid(unsafe_code)]

pub mod admin;
pub mod config;
pub mod correo;
pub mod http;
pub mod metricas;
pub mod procesar;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fe_store::Store;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};

use crate::config::Parametros;
use crate::metricas::Metricas;
use crate::procesar::Contexto;

/// Tareas en curso: el `JoinSet` y, por tarea, el evento que procesa.
struct EnCurso {
    tareas: JoinSet<i64>,
    eventos: HashMap<tokio::task::Id, i64>,
}

impl EnCurso {
    /// Registra el fin de una tarea; si no terminó bien (pánico o
    /// cancelación) devuelve su evento para soltar el lease.
    fn fin(&mut self, r: Result<(tokio::task::Id, i64), JoinError>) -> Option<i64> {
        match r {
            Ok((id, _)) => {
                self.eventos.remove(&id);
                None
            }
            Err(e) => {
                let evento = self.eventos.remove(&e.id());
                if e.is_panic() {
                    tracing::error!(outbox_id = evento, "tarea del worker terminó con pánico");
                } else {
                    tracing::warn!(outbox_id = evento, "tarea del worker cancelada");
                }
                evento
            }
        }
    }
}

async fn liberar(store: &Store, worker: &str, evento: Option<i64>) {
    let Some(id) = evento else { return };
    match store.liberar_lease(id, worker).await {
        Ok(true) => tracing::info!(outbox_id = id, "lease liberado"),
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(outbox_id = id, error = %e, "no se pudo liberar el lease; vencerá")
        }
    }
}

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
    let mut en_curso = EnCurso {
        tareas: JoinSet::new(),
        eventos: HashMap::new(),
    };
    let mut ultima_purga: Option<Instant> = None;
    let mut ultimo_barrido: Option<Instant> = None;
    tokio::pin!(apagado);
    loop {
        metricas.latir();
        while let Some(r) = en_curso.tareas.try_join_next_with_id() {
            let ev = en_curso.fin(r);
            liberar(&store, &p.id_worker, ev).await;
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
        if let Some(ctx) = &contexto
            && ultimo_barrido.is_none_or(|t| t.elapsed() >= p.barrido_tacita)
        {
            match procesar::radian::barrer_tacitas(&store, &ctx.radian.plazos, (ctx.radian.reloj)())
                .await
            {
                Ok(n) => {
                    ultimo_barrido = Some(Instant::now());
                    if n > 0 {
                        tracing::info!(encoladas = n, "aceptaciones tácitas encoladas");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "no se pudo barrer las aceptaciones tácitas"),
            }
        }
        let mut reclamados = 0usize;
        if let Some(ctx) = &contexto {
            let libres = semaforo.available_permits();
            if libres > 0 {
                // Nunca un evento que este proceso aún tiene en curso (p. ej.
                // una tarea cuyo lease venció y todavía no se canceló).
                let propios: Vec<i64> = en_curso.eventos.values().copied().collect();
                match store
                    .reclamar_outbox_excepto(
                        &ctx.id_worker,
                        i64::try_from(libres).unwrap_or(1),
                        p.lease,
                        &propios,
                    )
                    .await
                {
                    Ok(trabajos) => {
                        reclamados = trabajos.len();
                        for t in trabajos {
                            let Ok(permiso) = Arc::clone(&semaforo).acquire_owned().await else {
                                break;
                            };
                            let c = Arc::clone(ctx);
                            let evento = t.id;
                            let h = en_curso.tareas.spawn(async move {
                                let _permiso = permiso;
                                c.procesar(&t).await;
                                t.id
                            });
                            en_curso.eventos.insert(h.id(), evento);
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
            Some(r) = en_curso.tareas.join_next_with_id(), if !en_curso.tareas.is_empty() => {
                let ev = en_curso.fin(r);
                liberar(&store, &p.id_worker, ev).await;
            }
        }
    }
    tracing::info!(
        en_curso = en_curso.tareas.len(),
        "apagado: se espera a las tareas en curso"
    );
    let mut sueltos = Vec::new();
    let fin = tokio::time::timeout(p.gracia, async {
        while let Some(r) = en_curso.tareas.join_next_with_id().await {
            if let Some(ev) = en_curso.fin(r) {
                sueltos.push(ev);
            }
        }
    })
    .await;
    if fin.is_err() {
        tracing::warn!(
            canceladas = en_curso.tareas.len(),
            "apagado: tareas canceladas tras la gracia; se sueltan sus leases"
        );
        en_curso.tareas.abort_all();
        while let Some(r) = en_curso.tareas.join_next_with_id().await {
            if let Some(ev) = en_curso.fin(r) {
                sueltos.push(ev);
            }
        }
    }
    for ev in sueltos {
        liberar(&store, &p.id_worker, Some(ev)).await;
    }
}
