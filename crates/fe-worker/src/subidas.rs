//! Subida diferida del XML firmado al almacén (MinIO) y su conciliación.
//!
//! La emisión guarda el XML en `artefactos.contenido` dentro de su
//! transacción ([`fe_store::subidas`]). Esta tarea, independiente del bucle
//! del outbox (no le quita turnos ni agrega eventos):
//!
//! - Reclama lotes de pendientes (`FOR UPDATE SKIP LOCKED` + lease), verifica
//!   el SHA-256 de los bytes de la base y los sube con `If-None-Match: *`
//!   (`subir` dos veces el mismo contenido es éxito). Confirma el lote en una
//!   sentencia y, con `liberar` (por defecto), borra los bytes de la base.
//! - Errores: SHA-256 de la base distinto del registrado (`hash_distinto`) u
//!   otro contenido ya guardado en la llave (`objeto_distinto`): log de
//!   error y reintento con la espera máxima (requiere revisión: la alarma
//!   `FeSubidaAtrasada` lo hace visible). Almacén caído o lento (`error`):
//!   reintento con espera exponencial.
//! - Conciliación cada `conciliacion`: pendientes, atrasados (más de
//!   `atraso` sin subir) y antigüedad del más viejo en métricas; log de
//!   error si hay atrasados. Los atrasados se siguen reintentando.
//!
//! Logs: solo CUFE, NIT del emisor y código de error.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use fe_store::Store;
use fe_store::almacen::{AlmacenObjetos, ErrorAlmacen};
use fe_store::subidas::SubidaPendiente;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::metricas::Metricas;

/// Parámetros de la subida diferida.
#[derive(Debug, Clone)]
pub struct ParametrosSubida {
    /// Espera entre lotes cuando el último no llenó el lote.
    pub intervalo: Duration,
    /// Artefactos por lote.
    pub lote: i64,
    /// Subidas en paralelo dentro de un lote.
    pub paralelo: usize,
    /// Lease de cada reclamo (otro worker lo retoma si este muere).
    pub lease: Duration,
    /// Timeout de cada `PUT`.
    pub timeout: Duration,
    /// Pendiente por más de esto: atrasado (métrica y alarma).
    pub atraso: Duration,
    /// Intervalo de la conciliación (métricas).
    pub conciliacion: Duration,
    /// Liberar los bytes de la base tras confirmar la subida.
    pub liberar: bool,
    /// Espera inicial tras un error del almacén (se duplica por intento).
    pub espera_error: Duration,
    /// Espera máxima entre reintentos.
    pub espera_max: Duration,
}

impl Default for ParametrosSubida {
    fn default() -> Self {
        Self {
            intervalo: Duration::from_millis(500),
            lote: 64,
            paralelo: 8,
            lease: Duration::from_secs(120),
            timeout: Duration::from_secs(30),
            atraso: Duration::from_secs(10 * 60),
            conciliacion: Duration::from_secs(30),
            liberar: true,
            espera_error: Duration::from_secs(5),
            espera_max: Duration::from_secs(300),
        }
    }
}

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, d).as_ref());
    out
}

fn espera(p: &ParametrosSubida, intento: i32) -> Duration {
    let n = u32::try_from(intento.saturating_sub(1).clamp(0, 16)).unwrap_or(0);
    p.espera_error.saturating_mul(1u32 << n).min(p.espera_max)
}

/// Artefactos por reclamo: `lote`, sin pasar de lo que alcanza a subirse
/// dentro del lease aunque cada `PUT` agote su timeout (con una ronda de
/// margen). Así un almacén colgado no deja vencer el lease a mitad de lote.
fn lote_efectivo(p: &ParametrosSubida) -> i64 {
    let rondas = p.lease.as_millis() / p.timeout.as_millis().max(1);
    let rondas = usize::try_from(rondas.saturating_sub(1).max(1)).unwrap_or(usize::MAX);
    let tope = p.paralelo.max(1).saturating_mul(rondas);
    p.lote
        .clamp(1, i64::try_from(tope).unwrap_or(i64::MAX).max(1))
}

/// Resultado de una subida (etiqueta de `fe_worker_subidas_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultadoSubida {
    /// En el almacén (nueva o ya estaba con el mismo contenido).
    Subido,
    /// El almacén falló o no respondió a tiempo: se reintenta.
    Error,
    /// Los bytes de la base no coinciden con el SHA-256 registrado.
    HashDistinto,
    /// La llave ya existe en el almacén con otro contenido.
    ObjetoDistinto,
}

impl ResultadoSubida {
    /// Etiqueta.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subido => "subido",
            Self::Error => "error",
            Self::HashDistinto => "hash_distinto",
            Self::ObjetoDistinto => "objeto_distinto",
        }
    }
}

async fn subir_uno(
    almacen: &dyn AlmacenObjetos,
    p: &ParametrosSubida,
    s: SubidaPendiente,
) -> (Uuid, i32, ResultadoSubida) {
    let id = s.id;
    let intentos = s.intentos;
    if sha256(&s.contenido).as_slice() != s.sha256.as_slice() {
        tracing::error!(cufe = %s.cufe, nit_emisor = %s.nit_emisor, codigo = "hash_distinto", "el XML guardado en la base no coincide con su SHA-256; no se sube");
        return (id, intentos, ResultadoSubida::HashDistinto);
    }
    let r = tokio::time::timeout(
        p.timeout,
        almacen.guardar(&s.llave_objeto, s.contenido, &s.tipo_contenido),
    )
    .await;
    let res = match r {
        Ok(Ok(())) => ResultadoSubida::Subido,
        Ok(Err(ErrorAlmacen::YaExiste)) => {
            tracing::error!(cufe = %s.cufe, nit_emisor = %s.nit_emisor, codigo = "objeto_distinto", "el almacén ya tiene otro contenido en la llave del XML; no se confirma la subida");
            ResultadoSubida::ObjetoDistinto
        }
        Ok(Err(e)) => {
            tracing::warn!(cufe = %s.cufe, nit_emisor = %s.nit_emisor, codigo = "almacen", error = %e, "no se pudo subir el XML; se reintenta");
            ResultadoSubida::Error
        }
        Err(_) => {
            tracing::warn!(cufe = %s.cufe, nit_emisor = %s.nit_emisor, codigo = "almacen_timeout", "timeout subiendo el XML; se reintenta");
            ResultadoSubida::Error
        }
    };
    (id, intentos, res)
}

/// Reclama y sube un lote. Devuelve cuántos artefactos reclamó.
///
/// # Errors
/// [`fe_store::ErrorStore`] al reclamar o confirmar (el lease vence y se
/// retoma).
pub async fn subir_lote(
    store: &Store,
    almacen: &Arc<dyn AlmacenObjetos>,
    metricas: &Metricas,
    p: &ParametrosSubida,
) -> Result<usize, fe_store::ErrorStore> {
    let lote = store.reclamar_subidas(lote_efectivo(p), p.lease).await?;
    let n = lote.len();
    if n == 0 {
        return Ok(0);
    }
    let semaforo = Arc::new(Semaphore::new(p.paralelo.max(1)));
    let mut tareas = JoinSet::new();
    for s in lote {
        let almacen = Arc::clone(almacen);
        let p = p.clone();
        let sem = Arc::clone(&semaforo);
        tareas.spawn(async move {
            let _permiso = sem.acquire_owned().await;
            subir_uno(almacen.as_ref(), &p, s).await
        });
    }
    let mut subidos = Vec::with_capacity(n);
    while let Some(r) = tareas.join_next().await {
        let Ok((id, intentos, res)) = r else {
            // Pánico: el lease vence y otro intento lo retoma.
            tracing::error!("tarea de subida terminó con pánico");
            continue;
        };
        metricas.subida(res.as_str());
        match res {
            ResultadoSubida::Subido => subidos.push(id),
            ResultadoSubida::Error => {
                store
                    .fallo_subida(id, espera(p, intentos), res.as_str())
                    .await?;
            }
            ResultadoSubida::HashDistinto | ResultadoSubida::ObjetoDistinto => {
                store.fallo_subida(id, p.espera_max, res.as_str()).await?;
            }
        }
    }
    store.marcar_subidos(&subidos, p.liberar).await?;
    Ok(n)
}

/// Conciliación: actualiza las métricas y avisa de los atrasados.
pub async fn conciliar(store: &Store, metricas: &Metricas, p: &ParametrosSubida) -> bool {
    match store.resumen_subidas(p.atraso).await {
        Ok(r) => {
            if r.atrasados > 0 {
                tracing::error!(
                    atrasados = r.atrasados,
                    pendientes = r.pendientes,
                    codigo = "subida_atrasada",
                    "XML firmados sin subir al almacén después del plazo de conciliación; se siguen reintentando"
                );
            }
            metricas.resumen_subidas(r);
            true
        }
        Err(e) => {
            tracing::warn!(error = %e, "no se pudo conciliar las subidas");
            false
        }
    }
}

/// Bucle de subida y conciliación hasta que `apagado` cambie a `true`.
/// Un lote lleno encadena el siguiente sin esperar (vacía el backlog).
pub async fn ejecutar_subidas(
    store: Store,
    almacen: Arc<dyn AlmacenObjetos>,
    metricas: Arc<Metricas>,
    p: ParametrosSubida,
    mut apagado: watch::Receiver<bool>,
) {
    let mut ultima_conciliacion: Option<Instant> = None;
    loop {
        if *apagado.borrow() {
            break;
        }
        if ultima_conciliacion.is_none_or(|t| t.elapsed() >= p.conciliacion)
            && conciliar(&store, &metricas, &p).await
        {
            ultima_conciliacion = Some(Instant::now());
        }
        let lleno = match subir_lote(&store, &almacen, &metricas, &p).await {
            Ok(n) => i64::try_from(n).unwrap_or(i64::MAX) >= lote_efectivo(&p),
            Err(e) => {
                tracing::warn!(error = %e, "no se pudo procesar un lote de subidas");
                false
            }
        };
        if lleno {
            continue;
        }
        tokio::select! {
            r = apagado.changed() => if r.is_err() { break },
            () = tokio::time::sleep(p.intervalo) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn espera_exponencial_acotada() {
        let p = ParametrosSubida::default();
        assert_eq!(espera(&p, 1), Duration::from_secs(5));
        assert_eq!(espera(&p, 2), Duration::from_secs(10));
        assert_eq!(espera(&p, 30), Duration::from_secs(300));
    }

    #[test]
    fn lote_cabe_en_el_lease() {
        let p = ParametrosSubida::default();
        // 120 s / 30 s = 4 rondas, una de margen: 3 x 8.
        assert_eq!(lote_efectivo(&p), 24);
        assert_eq!(
            lote_efectivo(&ParametrosSubida {
                lote: 5,
                ..p.clone()
            }),
            5
        );
        let corto = ParametrosSubida {
            lease: Duration::from_secs(1),
            ..p
        };
        assert_eq!(lote_efectivo(&corto), 8);
    }

    #[test]
    fn etiquetas() {
        assert_eq!(ResultadoSubida::Subido.as_str(), "subido");
        assert_eq!(ResultadoSubida::HashDistinto.as_str(), "hash_distinto");
        assert_eq!(ResultadoSubida::ObjetoDistinto.as_str(), "objeto_distinto");
    }
}
