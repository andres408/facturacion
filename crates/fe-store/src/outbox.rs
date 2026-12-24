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
//!   cuyo lease venció (worker caído en el último intento) quedan fallidos
//!   (`ultimo_error = intentos_agotados`, log de error por evento).
//! - Un error no reintentable lo marca fallido de inmediato
//!   ([`Store::fallar_outbox`], [`TransaccionOutbox::fallar`]).
//! - Visibilidad y recuperación de los fallidos:
//!   [`Store::fallidos_por_evento`] (gauge `fe_outbox_fallidos{evento}`),
//!   [`Store::listar_fallidos`] y [`Store::reencolar_outbox`] (auditado).
//! - [`Store::abrir_trabajo`]: transacción del worker sobre un evento
//!   reclamado (fila bloqueada y lease verificado). En **una sola
//!   transacción**: transición de estado (auditada), artefactos de la DIAN o
//!   el PDF, y completar el evento encolando los siguientes.
//!
//! Interfaz pensada para el rol `fe_worker` (el rol `fe_api` no tiene
//! `UPDATE` sobre `outbox` ni sobre el estado de `documentos`).
//!
//! **Consultas por `id`**: «pendiente» se escribe
//! `coalesce(completado_en, fallido_en) IS NULL`, no como dos `IS NULL`. Es
//! equivalente, pero no coincide con el predicado de los índices parciales:
//! con la tabla vacía o sin estadísticas, Postgres prefería uno de ellos a
//! la llave primaria y recorría todos los pendientes en cada operación. Por
//! lo mismo, el alcance por emisor o estado se compara con
//! `IS NOT DISTINCT FROM` cuando ya se busca por `id`.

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
    /// Documento (eventos `enviar_dian`, `consultar_estado`,
    /// `entregar_adquirente`, `aceptacion_tacita`).
    pub documento_id: Option<Uuid>,
    /// Evento RADIAN (`enviar_evento`).
    pub evento_radian_id: Option<Uuid>,
    /// Documento recibido (`validar_recibido`).
    pub recibido_id: Option<Uuid>,
    /// Emisor del objetivo.
    pub emisor_id: Uuid,
    /// Evento.
    pub evento: EventoOutbox,
    /// Intento actual (1 = primero).
    pub intento: i32,
    /// Máximo de intentos.
    pub max_intentos: i32,
}

impl TrabajoOutbox {
    /// Documento del evento.
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] si el evento no apunta a un documento.
    pub fn documento(&self) -> Result<Uuid, ErrorStore> {
        self.documento_id
            .ok_or(ErrorStore::DatoInvalido("el evento no es de un documento"))
    }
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
        evento_radian_id: f.try_get("evento_radian_id")?,
        recibido_id: f.try_get("recibido_id")?,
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
    /// Auditoría diferida hasta justo antes del `COMMIT`: el registro toma
    /// la cabeza de la cadena del emisor (`FOR UPDATE`) y la retiene hasta
    /// el `COMMIT`, y la emisión de la API espera esa misma cabeza. Insertar
    /// la auditoría al final acorta ese tiempo a la última sentencia (misma
    /// transacción, mismo orden en la cadena).
    auditoria: Vec<EventoAuditoria>,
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
        self.reclamar_outbox_excepto(worker, lote, lease, &[]).await
    }

    /// Como [`Store::reclamar_outbox`], sin tomar los eventos `excluir`: los
    /// que este mismo proceso todavía tiene en curso. El fencing compara el
    /// dueño del lease (`bloqueado_por`), así que un proceso no debe volver
    /// a reclamar un evento cuyo lease venció mientras su propia tarea
    /// anterior sigue viva (serían dos tareas con el mismo dueño). Por la
    /// misma razón `FE_WORKER_ID` debe ser único por proceso.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn reclamar_outbox_excepto(
        &self,
        worker: &str,
        lote: i64,
        lease: Duration,
        excluir: &[i64],
    ) -> Result<Vec<TrabajoOutbox>, ErrorStore> {
        let mut tx = self.pool().begin().await?;
        // Sin intentos restantes y sin lease vivo: fallido (alarma).
        let agotados = sqlx::query(
            "UPDATE outbox
                SET fallido_en = now(), bloqueado_hasta = NULL, bloqueado_por = NULL,
                    ultimo_error = coalesce(ultimo_error, 'intentos_agotados')
              WHERE id IN (SELECT id FROM outbox
                            WHERE completado_en IS NULL AND fallido_en IS NULL
                              AND intentos >= max_intentos
                              AND (bloqueado_hasta IS NULL OR bloqueado_hasta < now())
                            FOR UPDATE SKIP LOCKED)
             RETURNING id, evento, ultimo_error",
        )
        .fetch_all(&mut *tx)
        .await?;
        for f in &agotados {
            let id: i64 = f.try_get("id")?;
            let evento: String = f.try_get("evento")?;
            let codigo: Option<String> = f.try_get("ultimo_error")?;
            tracing::error!(
                outbox_id = id,
                evento = %evento,
                codigo = codigo.as_deref().unwrap_or("intentos_agotados"),
                "evento del outbox fallido: agotó los intentos (reencolar con `fe-worker reencolar <id>`)"
            );
        }
        let filas = sqlx::query(
            "WITH elegidos AS (
                SELECT id FROM outbox
                 WHERE completado_en IS NULL AND fallido_en IS NULL
                   AND intentos < max_intentos
                   AND disponible_en <= now()
                   AND (bloqueado_hasta IS NULL OR bloqueado_hasta < now())
                   AND NOT (id = ANY($4))
                 ORDER BY disponible_en, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED)
             UPDATE outbox o
                SET bloqueado_hasta = now() + $3 * interval '1 millisecond',
                    bloqueado_por = $1,
                    intentos = o.intentos + 1
               FROM elegidos
              WHERE o.id = elegidos.id
             RETURNING o.id, o.documento_id, o.evento_radian_id, o.recibido_id, o.emisor_id,
                       o.evento, o.intentos, o.max_intentos",
        )
        .bind(worker)
        .bind(lote)
        .bind(ms(lease))
        .bind(excluir)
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

    /// Extiende el lease de un evento que `worker` sigue procesando (latido
    /// durante llamadas largas a la DIAN o al SMTP). Solo si el lease sigue
    /// siendo suyo y no venció: un lease perdido no se recupera.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn renovar_lease(
        &self,
        id: i64,
        worker: &str,
        lease: Duration,
    ) -> Result<(), ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET bloqueado_hasta = clock_timestamp() + $3 * interval '1 millisecond'
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= clock_timestamp()
                AND coalesce(completado_en, fallido_en) IS NULL",
        )
        .bind(id)
        .bind(worker)
        .bind(ms(lease))
        .execute(self.pool())
        .await?
        .rows_affected();
        if n == 1 {
            Ok(())
        } else {
            Err(ErrorStore::LeasePerdido)
        }
    }

    /// Marca el evento como completado.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`] si el lease ya no es de `worker`.
    pub async fn completar_outbox(&self, id: i64, worker: &str) -> Result<(), ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET completado_en = now(), bloqueado_hasta = NULL
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= now()
                AND coalesce(completado_en, fallido_en) IS NULL",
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
                AND coalesce(completado_en, fallido_en) IS NULL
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

    /// Marca el evento fallido **sin reintentos** (error que no se arregla
    /// reintentando: correo inválido, mensaje mayor que 2 MB). Fencing.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn fallar_outbox(
        &self,
        id: i64,
        worker: &str,
        codigo_error: &str,
    ) -> Result<(), ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox
                SET fallido_en = now(), bloqueado_hasta = NULL, bloqueado_por = NULL,
                    ultimo_error = $3
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= clock_timestamp()
                AND coalesce(completado_en, fallido_en) IS NULL",
        )
        .bind(id)
        .bind(worker)
        .bind(codigo_corto(codigo_error))
        .execute(self.pool())
        .await?
        .rows_affected();
        if n == 1 {
            Ok(())
        } else {
            Err(ErrorStore::LeasePerdido)
        }
    }

    /// Suelta el lease de un evento que `worker` dejó de procesar (apagado
    /// ordenado): otro worker lo toma enseguida en vez de esperar a que
    /// venza. Devuelve `false` si ya no era suyo.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn liberar_lease(&self, id: i64, worker: &str) -> Result<bool, ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET bloqueado_hasta = NULL, bloqueado_por = NULL
              WHERE id = $1 AND bloqueado_por = $2
                AND coalesce(completado_en, fallido_en) IS NULL",
        )
        .bind(id)
        .bind(worker)
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Suma una respuesta "no encontrado" seguida de `GetStatus` al evento
    /// (fencing) y devuelve el total seguido.
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn sumar_no_encontrado(&self, id: i64, worker: &str) -> Result<i32, ErrorStore> {
        sqlx::query_scalar(
            "UPDATE outbox SET no_encontrado_seguidos = no_encontrado_seguidos + 1
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= clock_timestamp()
                AND coalesce(completado_en, fallido_en) IS NULL
             RETURNING no_encontrado_seguidos",
        )
        .bind(id)
        .bind(worker)
        .fetch_optional(self.pool())
        .await?
        .ok_or(ErrorStore::LeasePerdido)
    }

    /// Reinicia la racha de "no encontrado" (la DIAN respondió que el
    /// documento está en proceso: sí lo tiene).
    ///
    /// # Errors
    /// [`ErrorStore::LeasePerdido`]; [`ErrorStore::Bd`].
    pub async fn reiniciar_no_encontrado(&self, id: i64, worker: &str) -> Result<(), ErrorStore> {
        let n = sqlx::query(
            "UPDATE outbox SET no_encontrado_seguidos = 0
              WHERE id = $1 AND bloqueado_por = $2 AND bloqueado_hasta >= clock_timestamp()
                AND coalesce(completado_en, fallido_en) IS NULL",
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

    /// Racha actual de "no encontrado" del evento (pruebas y diagnóstico).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`]; [`ErrorStore::NoEncontrado`].
    pub async fn no_encontrado_seguidos(&self, id: i64) -> Result<i32, ErrorStore> {
        sqlx::query_scalar("SELECT no_encontrado_seguidos FROM outbox WHERE id = $1")
            .bind(id)
            .fetch_optional(self.pool())
            .await?
            .ok_or(ErrorStore::NoEncontrado)
    }

    /// Eventos fallidos por tipo de evento (gauge
    /// `fe_outbox_fallidos{evento}`, leído de la base en cada scrape: no
    /// depende del proceso que los marcó). Uno reencolado deja de contar.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn fallidos_por_evento(&self) -> Result<Vec<(EventoOutbox, i64)>, ErrorStore> {
        let filas = sqlx::query(
            "SELECT evento, count(*)::bigint AS n FROM outbox
              WHERE fallido_en IS NOT NULL
              GROUP BY evento ORDER BY evento",
        )
        .fetch_all(self.pool())
        .await?;
        filas
            .iter()
            .map(|f| {
                Ok((
                    EventoOutbox::desde_bd(f.try_get("evento")?)?,
                    f.try_get::<i64, _>("n")?,
                ))
            })
            .collect()
    }

    /// Eventos fallidos (para el operador): id, evento, intentos, código del
    /// último error y fecha. Sin datos del documento.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn listar_fallidos(&self, limite: i64) -> Result<Vec<EventoFallido>, ErrorStore> {
        let filas = sqlx::query(
            "SELECT id, evento, intentos, ultimo_error, fallido_en FROM outbox
              WHERE fallido_en IS NOT NULL ORDER BY fallido_en DESC, id DESC LIMIT $1",
        )
        .bind(limite.clamp(1, 10_000))
        .fetch_all(self.pool())
        .await?;
        filas
            .iter()
            .map(|f| {
                Ok(EventoFallido {
                    id: f.try_get("id")?,
                    evento: EventoOutbox::desde_bd(f.try_get("evento")?)?,
                    intentos: f.try_get("intentos")?,
                    ultimo_error: f.try_get("ultimo_error")?,
                    fallido_en: f.try_get("fallido_en")?,
                })
            })
            .collect()
    }

    /// Reencola un evento **fallido** (acción del operador tras corregir la
    /// causa): `intentos = 0`, disponible ya, sin lease ni racha. Queda en
    /// la auditoría (`outbox.reencolado`, con quién y el último error). Si
    /// ya hay un evento pendiente del mismo tipo para el documento:
    /// [`ErrorStore::Duplicado`].
    ///
    /// # Errors
    /// [`ErrorStore::NoEncontrado`] si no existe o no está fallido;
    /// [`ErrorStore::Duplicado`]; [`ErrorStore::Bd`].
    pub async fn reencolar_outbox(
        &self,
        id: i64,
        operador: &str,
    ) -> Result<EventoFallido, ErrorStore> {
        let mut tx = self.pool().begin().await?;
        let f = sqlx::query(
            "SELECT o.id, o.evento, o.intentos, o.ultimo_error, o.fallido_en,
                    coalesce(o.documento_id, o.evento_radian_id, o.recibido_id) AS entidad_id,
                    o.emisor_id
               FROM outbox o
              WHERE o.id = $1 AND o.fallido_en IS NOT NULL AND o.completado_en IS NULL
              FOR UPDATE OF o",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ErrorStore::NoEncontrado)?;
        let antes = EventoFallido {
            id: f.try_get("id")?,
            evento: EventoOutbox::desde_bd(f.try_get("evento")?)?,
            intentos: f.try_get("intentos")?,
            ultimo_error: f.try_get("ultimo_error")?,
            fallido_en: f.try_get("fallido_en")?,
        };
        let documento_id: Uuid = f.try_get("entidad_id")?;
        let emisor_id: Uuid = f.try_get("emisor_id")?;
        sqlx::query(
            "UPDATE outbox
                SET fallido_en = NULL, intentos = 0, disponible_en = now(),
                    bloqueado_hasta = NULL, bloqueado_por = NULL,
                    ultimo_error = 'reencolado', no_encontrado_seguidos = 0
              WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let operador: String = operador.chars().take(64).collect();
        auditoria::registrar(
            &mut tx,
            &EventoAuditoria::nuevo(emisor_id, "outbox.reencolado", Some(documento_id))
                .con("outbox_id", id.to_string())
                .con("evento", antes.evento.as_str())
                .con("intentos", antes.intentos.to_string())
                .con(
                    "ultimo_error",
                    antes.ultimo_error.clone().unwrap_or_default(),
                )
                .con("operador", operador),
        )
        .await?;
        tx.commit().await?;
        Ok(antes)
    }
}

/// Evento fallido del outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoFallido {
    /// Identificador.
    pub id: i64,
    /// Evento.
    pub evento: EventoOutbox,
    /// Intentos hechos.
    pub intentos: i32,
    /// Código del último error (nunca datos).
    pub ultimo_error: Option<String>,
    /// Cuándo quedó fallido.
    pub fallido_en: Option<time::OffsetDateTime>,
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
            "SELECT o.id, o.documento_id, o.evento_radian_id, o.recibido_id, o.emisor_id,
                    o.evento, o.intentos, o.max_intentos
               FROM outbox o
              WHERE o.id = $1 AND o.bloqueado_por = $2 AND o.bloqueado_hasta >= clock_timestamp()
                AND coalesce(o.completado_en, o.fallido_en) IS NULL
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
            auditoria: Vec::new(),
        })
    }
}

impl TransaccionOutbox {
    /// Evento de la transacción.
    #[must_use]
    pub fn trabajo(&self) -> &TrabajoOutbox {
        &self.trabajo
    }

    pub(crate) fn conexion(&mut self) -> &mut sqlx::PgConnection {
        &mut self.tx
    }

    /// Confirma lo hecho **sin** completar el evento: el lease sigue siendo
    /// del worker (p. ej. `firmado -> enviado` antes de llamar a la DIAN,
    /// o los artefactos antes de enviar el correo). La siguiente
    /// [`Store::abrir_trabajo`] vuelve a verificar el lease.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn confirmar(mut self) -> Result<(), ErrorStore> {
        self.volcar_auditoria().await?;
        self.tx.commit().await?;
        Ok(())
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
        let documento_id = self.trabajo.documento()?;
        let n = sqlx::query(
            "UPDATE documentos SET estado = $3, codigo_dian = coalesce($4, codigo_dian)
              WHERE id = $1 AND estado IS NOT DISTINCT FROM $2",
        )
        .bind(documento_id)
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
            Some(documento_id),
        )
        .con("de", de.as_str())
        .con("a", a.as_str());
        if let Some(c) = codigo_dian {
            ev = ev.con("codigo_dian", c);
        }
        self.auditoria.push(ev);
        Ok(())
    }

    /// Inserta la auditoría diferida (en orden). Antes de cada `COMMIT`.
    async fn volcar_auditoria(&mut self) -> Result<(), ErrorStore> {
        for ev in std::mem::take(&mut self.auditoria) {
            auditoria::registrar(&mut self.tx, &ev).await?;
        }
        Ok(())
    }

    /// Registra un artefacto del documento (ApplicationResponse,
    /// AttachedDocument, PDF, ZIP de envío). Subir el objeto al almacén
    /// **antes** de llamar (mismo orden seguro que la emisión).
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] si es de otro documento;
    /// [`ErrorStore::Duplicado`]; [`ErrorStore::Bd`].
    pub async fn registrar_artefacto(&mut self, a: &NuevoArtefacto) -> Result<(), ErrorStore> {
        if Some(a.documento_id) != self.trabajo.documento_id {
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
        self.auditoria.push(ev.clone());
        Ok(())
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
              WHERE id = $1 AND coalesce(completado_en, fallido_en) IS NULL",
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
                    "INSERT INTO outbox (documento_id, evento_radian_id, recibido_id, evento,
                                         disponible_en)
                     VALUES ($1, $2, $3, $4, now() + $5 * interval '1 millisecond') RETURNING id",
                )
                .bind(self.trabajo.documento_id)
                .bind(self.trabajo.evento_radian_id)
                .bind(self.trabajo.recibido_id)
                .bind(evento.as_str())
                .bind(ms(*retraso))
                .fetch_one(&mut *self.tx)
                .await?,
            );
        }
        self.volcar_auditoria().await?;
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
        self.volcar_auditoria().await?;
        self.tx.commit().await?;
        Ok(if fallido {
            Reprogramado::Fallido
        } else {
            Reprogramado::Reintentar
        })
    }

    /// Marca el evento fallido sin reintentos (lo hecho en la transacción,
    /// p. ej. la auditoría del motivo, también se confirma).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn fallar(mut self, codigo_error: &str) -> Result<(), ErrorStore> {
        sqlx::query(
            "UPDATE outbox
                SET fallido_en = now(), bloqueado_hasta = NULL, bloqueado_por = NULL,
                    ultimo_error = $2
              WHERE id = $1",
        )
        .bind(self.trabajo.id)
        .bind(codigo_corto(codigo_error))
        .execute(&mut *self.tx)
        .await?;
        self.volcar_auditoria().await?;
        self.tx.commit().await?;
        Ok(())
    }
}
