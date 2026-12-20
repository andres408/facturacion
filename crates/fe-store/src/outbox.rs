//! Lectura del outbox para el worker (parte B).
//!
//! - [`Store::reclamar_outbox`]: toma hasta `lote` eventos disponibles con
//!   `FOR UPDATE SKIP LOCKED` (varios workers no se pisan) y les pone un
//!   **lease** (`bloqueado_hasta`, `bloqueado_por`) e incrementa `intentos`.
//!   Un evento cuyo lease venció (worker caído) vuelve a estar disponible.
//! - [`Store::completar_outbox`] y [`Store::reprogramar_outbox`] solo actúan
//!   si el lease sigue siendo del mismo worker ("fencing"); si no,
//!   [`ErrorStore::LeasePerdido`].
//! - Al reprogramar con `intentos >= max_intentos` el evento queda
//!   `fallido_en` (no se reintenta más; alarma). `reclamar_outbox` nunca
//!   entrega un evento sin intentos restantes: los que agotaron intentos y
//!   cuyo lease venció (worker caído en el último intento) quedan fallidos.
//! - [`Store::abrir_trabajo`]: transacción del worker sobre un evento
//!   reclamado (fila bloqueada y lease verificado). En **una sola
//!   transacción**: transición de estado (auditada), artefactos de la DIAN o
//!   el PDF, y completar el evento encolando los siguientes.
//!
//! Interfaz pensada para el rol `fe_worker` (el rol `fe_api` no tiene
//! `UPDATE` sobre `outbox` ni sobre el estado de `documentos`).

use std::time::Duration;

use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::Store;
use crate::auditoria::{self, EventoAuditoria};
use crate::error::ErrorStore;
use crate::modelo::{EstadoDocumento, EventoOutbox, NuevoArtefacto};

/// Trabajo reclamado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrabajoOutbox {
    /// Identificador del evento.
    pub id: i64,
    /// Documento.
    pub documento_id: Uuid,
    /// Emisor del documento.
    pub emisor_id: Uuid,
    /// Evento.
    pub evento: EventoOutbox,
    /// Intento actual (1 = primero).
    pub intento: i32,
    /// Máximo de intentos.
    pub max_intentos: i32,
}

/// Resultado de [`Store::reprogramar_outbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reprogramado {
    /// Volverá a estar disponible.
    Reintentar,
    /// Agotó los intentos.
    Fallido,
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn trabajo_desde(f: &PgRow) -> Result<TrabajoOutbox, ErrorStore> {
    Ok(TrabajoOutbox {
        id: f.try_get("id")?,
        documento_id: f.try_get("documento_id")?,
        emisor_id: f.try_get("emisor_id")?,
        evento: EventoOutbox::desde_bd(f.try_get("evento")?)?,
        intento: f.try_get("intentos")?,
        max_intentos: f.try_get("max_intentos")?,
    })
}

fn codigo_corto(c: &str) -> String {
    c.chars().take(200).collect()
}

/// Transacción del worker sobre un evento reclamado. Se revierte si se
/// suelta sin [`TransaccionOutbox::completar`] o
/// [`TransaccionOutbox::reprogramar`].
#[derive(Debug)]
pub struct TransaccionOutbox {
    tx: Transaction<'static, Postgres>,
    trabajo: TrabajoOutbox,
}

impl Store {
    /// Reclama hasta `lote` eventos para `worker` con un lease de `lease`.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn reclamar_outbox(
        &self,
        worker: &str,
        lote: i64,
        lease: Duration,
    ) -> Result<Vec<TrabajoOutbox>, ErrorStore> {
        let mut tx = self.pool().begin().await?;
        // Sin intentos restantes y sin lease vivo: fallido (alarma).
        sqlx::query(
            "UPDATE outbox
                SET fallido_en = now(), bloqueado_hasta = NULL, bloqueado_por = NULL,
                    ultimo_error = coalesce(ultimo_error, 'intentos_agotados')
              WHERE id IN (SELECT id FROM outbox
                            WHERE completado_en IS NULL AND fallido_en IS NULL
                              AND intentos >= max_intentos
                              AND (bloqueado_hasta IS NULL OR bloqueado_hasta < now())
                            FOR UPDATE SKIP LOCKED)",
        )
        .execute(&mut *tx)
        .await?;
        let filas = sqlx::query(
            "WITH elegidos AS (
                SELECT id FROM outbox
                 WHERE completado_en IS NULL AND fallido_en IS NULL
                   AND intentos < max_intentos
                   AND disponible_en <= now()
                   AND (bloqueado_hasta IS NULL OR bloqueado_hasta < now())
                 ORDER BY disponible_en, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED)
             UPDATE outbox o
                SET bloqueado_hasta = now() + $3 * interval '1 millisecond',
                    bloqueado_por = $1,
                    intentos = o.intentos + 1
               FROM elegidos, documentos d
              WHERE o.id = elegidos.id AND d.id = o.documento_id
             RETURNING o.id, o.documento_id, d.emisor_id, o.evento, o.intentos, o.max_intentos",
        )
        .bind(worker)
        .bind(lote)
        .bind(ms(lease))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut v = filas
            .iter()
            .map(trabajo_desde)
            .collect::<Result<Vec<_>, ErrorStore>>()?;
        v.sort_by_key(|t| t.id);
        Ok(v)
    }

    /// Marca el evento como completado.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`] si el lease ya no es de `worker`.
    pub async fn completar_outbox(&self, id: i64, worker: &str) -> Result<(), ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET completado_en = now(), bloqueado_hasta = NULL
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= now()
                AND completado_en IS NULL AND fallido_en IS NULL",
        )
        .bind(id)
        .bind(worker)
        .execute(self.pool())
        .await?
        .rows_affected();
        if n == 1 {
            Ok(())
        } else {
            Err(ErrorStore::LeasePerdido)
        }
    }

    /// Libera el evento para reintentar tras `retraso`, guardando solo un
    /// código de error (nunca XML ni PII). Si agotó los intentos, lo marca
    /// fallido.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`] si el lease ya no es de `worker`.
    pub async fn reprogramar_outbox(
        &self,
        id: i64,
        worker: &str,
        retraso: Duration,
        codigo_error: &str,
    ) -> Result<Reprogramado, ErrorStore> {
        let codigo = codigo_corto(codigo_error);
        let fila = sqlx::query(
            "UPDATE outbox
                SET disponible_en = now() + $3 * interval '1 millisecond',
                    bloqueado_hasta = NULL,
                    bloqueado_por = NULL,
                    ultimo_error = $4,
                    fallido_en = CASE WHEN intentos >= max_intentos THEN now() END
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= now()
                AND completado_en IS NULL AND fallido_en IS NULL
             RETURNING fallido_en IS NOT NULL AS fallido",
        )
        .bind(id)
        .bind(worker)
        .bind(ms(retraso))
        .bind(codigo)
        .fetch_optional(self.pool())
        .await?
        .ok_or(ErrorStore::LeasePerdido)?;
        Ok(if fila.try_get::<bool, _>("fallido")? {
            Reprogramado::Fallido
        } else {
            Reprogramado::Reintentar
        })
    }
}

impl Store {
    /// Abre la transacción del worker sobre `trabajo`: bloquea la fila del
    /// evento y verifica que el lease siga siendo de `worker` (fencing).
    /// Mientras la transacción esté abierta ningún otro worker puede
    /// reclamar el evento (`SKIP LOCKED`).
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn abrir_trabajo(
        &self,
        trabajo: &TrabajoOutbox,
        worker: &str,
    ) -> Result<TransaccionOutbox, ErrorStore> {
        let mut tx = self.pool().begin().await?;
        let fila = sqlx::query(
            "SELECT o.id, o.documento_id, d.emisor_id, o.evento, o.intentos, o.max_intentos
               FROM outbox o JOIN documentos d ON d.id = o.documento_id
              WHERE o.id = $1 AND o.bloqueado_por = $2 AND o.bloqueado_hasta >= clock_timestamp()
                AND o.completado_en IS NULL AND o.fallido_en IS NULL
              FOR UPDATE OF o",
        )
        .bind(trabajo.id)
        .bind(worker)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ErrorStore::LeasePerdido)?;
        Ok(TransaccionOutbox {
            tx,
            trabajo: trabajo_desde(&fila)?,
        })
    }
}

impl TransaccionOutbox {
    /// Evento de la transacción.
    #[must_use]
    pub fn trabajo(&self) -> &TrabajoOutbox {
        &self.trabajo
    }

    /// Cambia el estado del documento de `de` a `a` y lo audita.
    ///
    /// # Errors
    /// [`ErrorStore::TransicionInvalida`]; [`ErrorStore::Bd`].
    pub async fn transicionar(
        &mut self,
        de: EstadoDocumento,
        a: EstadoDocumento,
        codigo_dian: Option<&str>,
    ) -> Result<(), ErrorStore> {
        if !de.puede_pasar_a(a) {
            return Err(ErrorStore::TransicionInvalida { de, a });
        }
        let n = sqlx::query(
            "UPDATE documentos SET estado = $3, codigo_dian = coalesce($4, codigo_dian)
              WHERE id = $1 AND estado = $2",
        )
        .bind(self.trabajo.documento_id)
        .bind(de.as_str())
        .bind(a.as_str())
        .bind(codigo_dian)
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Err(ErrorStore::TransicionInvalida { de, a });
        }
        let mut ev = EventoAuditoria::nuevo(
            self.trabajo.emisor_id,
            "documento.estado",
            Some(self.trabajo.documento_id),
        )
        .con("de", de.as_str())
        .con("a", a.as_str());
        if let Some(c) = codigo_dian {
            ev = ev.con("codigo_dian", c);
        }
        auditoria::registrar(&mut self.tx, &ev).await
    }

    /// Registra un artefacto del documento (ApplicationResponse,
    /// AttachedDocument, PDF, ZIP de envío). Subir el objeto al almacén
    /// **antes** de llamar (mismo orden seguro que la emisión).
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] si es de otro documento;
    /// [`ErrorStore::Duplicado`]; [`ErrorStore::Bd`].
    pub async fn registrar_artefacto(&mut self, a: &NuevoArtefacto) -> Result<(), ErrorStore> {
        if a.documento_id != self.trabajo.documento_id {
            return Err(ErrorStore::DatoInvalido("artefacto de otro documento"));
        }
        sqlx::query(
            "INSERT INTO artefactos (id, documento_id, tipo, llave_objeto, sha256, tamano,
                                     tipo_contenido)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(Uuid::new_v4())
        .bind(a.documento_id)
        .bind(a.tipo.as_str())
        .bind(&a.llave_objeto)
        .bind(a.sha256.as_slice())
        .bind(a.tamano)
        .bind(&a.tipo_contenido)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Registra un evento de auditoría adicional (del mismo emisor).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn auditar(&mut self, ev: &EventoAuditoria) -> Result<(), ErrorStore> {
        if ev.emisor_id != self.trabajo.emisor_id {
            return Err(ErrorStore::DatoInvalido("evento de otro emisor"));
        }
        auditoria::registrar(&mut self.tx, ev).await
    }

    /// Completa el evento, encola los `siguientes` (evento y retraso) para el
    /// mismo documento y confirma: todo o nada.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn completar(
        mut self,
        siguientes: &[(EventoOutbox, Duration)],
    ) -> Result<Vec<i64>, ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET completado_en = now(), bloqueado_hasta = NULL
              WHERE id = $1 AND completado_en IS NULL AND fallido_en IS NULL",
        )
        .bind(self.trabajo.id)
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Err(ErrorStore::LeasePerdido);
        }
        let mut ids = Vec::with_capacity(siguientes.len());
        for (evento, retraso) in siguientes {
            ids.push(
                sqlx::query_scalar(
                    "INSERT INTO outbox (documento_id, evento, disponible_en)
                     VALUES ($1, $2, now() + $3 * interval '1 millisecond') RETURNING id",
                )
                .bind(self.trabajo.documento_id)
                .bind(evento.as_str())
                .bind(ms(*retraso))
                .fetch_one(&mut *self.tx)
                .await?,
            );
        }
        self.tx.commit().await?;
        Ok(ids)
    }

    /// Reprograma el evento (lo hecho en la transacción también se confirma,
    /// p. ej. la transición a `incierto`).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn reprogramar(
        mut self,
        retraso: Duration,
        codigo_error: &str,
    ) -> Result<Reprogramado, ErrorStore> {
        let fallido: bool = sqlx::query_scalar(
            "UPDATE outbox
                SET disponible_en = now() + $2 * interval '1 millisecond',
                    bloqueado_hasta = NULL, bloqueado_por = NULL, ultimo_error = $3,
                    fallido_en = CASE WHEN intentos >= max_intentos THEN now() END
              WHERE id = $1
             RETURNING fallido_en IS NOT NULL",
        )
        .bind(self.trabajo.id)
        .bind(ms(retraso))
        .bind(codigo_corto(codigo_error))
        .fetch_one(&mut *self.tx)
        .await?;
        self.tx.commit().await?;
        Ok(if fallido {
            Reprogramado::Fallido
        } else {
            Reprogramado::Reintentar
        })
    }
}
