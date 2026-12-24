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
//! - Barrido de contingencia tipo 03 (Fase 6B, `barrido_contingencia`):
//!   libera la transmisión retenida de los periodos ya restablecidos
//!   (`disponible_en` = instante del restablecimiento: salen antes que todo
//!   lo emitido después y entre ellos en orden de emisión) y actualiza las
//!   métricas `fe_contingencia_*`; si hay documentos con el plazo legal
//!   (48 h) vencido, log de error en cada barrido. Opcional y apagada por
//!   defecto: activación automática si el circuito de la DIAN lleva
//!   `contingencia_automatica` sin cerrarse ([`config`]).
//! - Subida diferida del XML firmado a MinIO ([`subidas`], tarea propia,
//!   fuera del outbox): la emisión lo deja en la base y aquí se sube,
//!   se verifica, se confirma y se concilia (alarma de atrasados).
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
#[cfg(feature = "carga")]
pub mod carga;
pub mod config;
pub mod correo;
pub mod http;
pub mod metricas;
pub mod procesar;
pub mod subidas;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fe_dian::EstadoCircuito;
use fe_store::Store;
use fe_store::almacen::AlmacenObjetos;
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

/// Libera lo retenido de periodos restablecidos y actualiza las métricas
/// de contingencia. `true` si terminó.
async fn barrer_contingencia(store: &Store, metricas: &Metricas, aviso: Duration) -> bool {
    match store.liberar_contingencia().await {
        Ok(0) => {}
        Ok(n) => tracing::warn!(
            liberados = n,
            estado = "contingencia_transmision",
            "contingencia restablecida: se libera la transmisión de lo retenido"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "no se pudo liberar la contingencia");
            return false;
        }
    }
    match store.resumen_contingencia(None, aviso).await {
        Ok(r) => {
            if r.vencidos > 0 {
                tracing::error!(
                    vencidos = r.vencidos,
                    codigo = "contingencia_plazo_vencido",
                    "documentos de contingencia sin validar después del plazo legal de 48 h"
                );
            } else if r.por_vencer > 0 {
                tracing::warn!(
                    por_vencer = r.por_vencer,
                    codigo = "contingencia_por_vencer",
                    "documentos de contingencia cerca del plazo legal de transmisión"
                );
            }
            metricas.contingencia(r);
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "no se pudo resumir la contingencia");
            false
        }
    }
}

/// Activación automática (apagada por defecto): cuenta el tiempo con el
/// circuito de la DIAN sin cerrarse y, al pasar el umbral, abre un periodo
/// para cada emisor activo que no tenga uno; una sola vez por caída.
#[derive(Debug, Default)]
struct ContingenciaAutomatica {
    sin_cerrar_desde: Option<Instant>,
    activada: bool,
}

impl ContingenciaAutomatica {
    async fn revisar(&mut self, store: &Store, estado: EstadoCircuito, umbral: Duration) {
        if estado == EstadoCircuito::Cerrado {
            self.sin_cerrar_desde = None;
            self.activada = false;
            return;
        }
        let desde = *self.sin_cerrar_desde.get_or_insert_with(Instant::now);
        if self.activada || desde.elapsed() < umbral {
            return;
        }
        match store
            .activar_contingencia_automatica("circuito-dian-abierto", "fe-worker")
            .await
        {
            Ok(nuevos) => {
                self.activada = true;
                match store.emisores_sin_rango_contingencia().await {
                    Ok(0) => {}
                    Ok(n) => tracing::error!(
                        emisores = n,
                        codigo = "sin_rango_contingencia",
                        "emisores activos sin rango de contingencia vigente: no se les activó la contingencia"
                    ),
                    Err(e) => {
                        tracing::warn!(error = %e, "no se pudo contar los emisores sin rango de contingencia");
                    }
                }
                if !nuevos.is_empty() {
                    tracing::error!(
                        emisores = nuevos.len(),
                        estado = "contingencia_activada",
                        codigo = "circuito-dian-abierto",
                        "contingencia tipo 03 activada automáticamente (circuito de la DIAN sin cerrar); restablecer a mano"
                    );
                }
            }
            Err(e) => tracing::warn!(error = %e, "no se pudo activar la contingencia automática"),
        }
    }
}

/// Tarea de subidas diferidas, vigilada por el bucle: si termina sin que se
/// le pida (pánico), se registra y se vuelve a lanzar.
/// Solo actúa en compilaciones con `panic = "unwind"`: en release (`abort`)
/// un pánico termina el proceso y lo levanta la política `restart`.
struct Subidas {
    store: Store,
    almacen: Arc<dyn AlmacenObjetos>,
    metricas: Arc<Metricas>,
    p: subidas::ParametrosSubida,
    fin: tokio::sync::watch::Sender<bool>,
    tarea: tokio::task::JoinHandle<()>,
}

impl Subidas {
    fn lanzar(
        store: Store,
        almacen: Arc<dyn AlmacenObjetos>,
        metricas: Arc<Metricas>,
        p: subidas::ParametrosSubida,
    ) -> Self {
        let (fin, rx) = tokio::sync::watch::channel(false);
        let tarea = tokio::spawn(subidas::ejecutar_subidas(
            store.clone(),
            Arc::clone(&almacen),
            Arc::clone(&metricas),
            p.clone(),
            rx,
        ));
        Self {
            store,
            almacen,
            metricas,
            p,
            fin,
            tarea,
        }
    }

    fn vigilar(&mut self) {
        if !self.tarea.is_finished() {
            return;
        }
        tracing::error!(
            codigo = "subidas_detenidas",
            "la tarea de subidas terminó de forma inesperada; se vuelve a lanzar"
        );
        self.tarea = tokio::spawn(subidas::ejecutar_subidas(
            self.store.clone(),
            Arc::clone(&self.almacen),
            Arc::clone(&self.metricas),
            self.p.clone(),
            self.fin.subscribe(),
        ));
    }
}

/// Como [`ejecutar_con_almacen`], con el almacén del `contexto`.
pub async fn ejecutar<F>(
    store: Store,
    metricas: Arc<Metricas>,
    contexto: Option<Arc<Contexto>>,
    p: &Parametros,
    apagado: F,
) where
    F: Future<Output = ()>,
{
    let almacen = contexto.as_ref().map(|c| Arc::clone(&c.almacen));
    ejecutar_con_almacen(store, metricas, contexto, almacen, p, apagado).await;
}

/// Ejecuta el bucle hasta que `apagado` se completa. Con `contexto` `None`
/// (`FE_DIAN=ninguno`) no procesa el outbox: solo mantenimiento y, si hay
/// `almacen`, la subida diferida del XML (la API puede estar emitiendo).
pub async fn ejecutar_con_almacen<F>(
    store: Store,
    metricas: Arc<Metricas>,
    contexto: Option<Arc<Contexto>>,
    almacen: Option<Arc<dyn AlmacenObjetos>>,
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
    let mut ultimo_barrido_contingencia: Option<Instant> = None;
    let mut automatica = ContingenciaAutomatica::default();
    let mut subidas =
        almacen.map(|a| Subidas::lanzar(store.clone(), a, Arc::clone(&metricas), p.subida.clone()));
    tokio::pin!(apagado);
    loop {
        metricas.latir();
        if let Some(s) = &mut subidas {
            s.vigilar();
        }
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
        if ultimo_barrido_contingencia.is_none_or(|t| t.elapsed() >= p.barrido_contingencia)
            && barrer_contingencia(&store, &metricas, p.aviso_contingencia).await
        {
            ultimo_barrido_contingencia = Some(Instant::now());
        }
        if let (Some(ctx), Some(umbral)) = (&contexto, p.contingencia_automatica) {
            automatica
                .revisar(&store, ctx.procesamiento.dian.estado_circuito(), umbral)
                .await;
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
    // Un solo plazo (`gracia`) para las tareas y las subidas: el
    // orquestador mata el proceso poco después.
    let limite = tokio::time::Instant::now() + p.gracia;
    if let Some(s) = &subidas {
        let _ = s.fin.send(true);
    }
    let mut sueltos = Vec::new();
    let fin = tokio::time::timeout_at(limite, async {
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
    // Subidas: termina el lote en curso (idempotente si se corta: el lease
    // vence y otro worker lo retoma).
    if let Some(mut s) = subidas
        && tokio::time::timeout_at(limite, &mut s.tarea).await.is_err()
    {
        s.tarea.abort();
    }
}
