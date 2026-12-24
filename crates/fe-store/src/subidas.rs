//! Subida diferida al almacén de los artefactos que la emisión guarda en la
//! base (migración `20261224000001_xml_en_base`).
//!
//! La API inserta el XML firmado con `contenido` y `subido_en` NULL en la
//! misma transacción del documento ([`crate::EmisionEnCurso::registrar_artefacto_pendiente`]).
//! El worker:
//!
//! 1. [`Store::reclamar_subidas`]: toma un lote de pendientes con
//!    `FOR UPDATE SKIP LOCKED` y un lease (`subida_reclamada_hasta`), en orden
//!    de creación. Varios workers no se pisan; si uno muere, el lease vence
//!    y otro lo retoma.
//! 2. Verifica el SHA-256 de `contenido` contra `sha256` y sube con
//!    `If-None-Match: *`. Subir dos veces el mismo contenido es éxito (la
//!    subida es idempotente); otro contenido en la llave es error.
//! 3. [`Store::marcar_subidos`]: `subido_en = now()` y, si se pide, libera
//!    `contenido`. O [`Store::fallo_subida`]: reintento con espera.
//!
//! [`Store::resumen_subidas`] alimenta las métricas y la conciliación
//! (pendientes con más de N minutos: alarma).
//!
//! Sin cerrojos largos: el lease se toma en una transacción corta y la
//! subida ocurre fuera de ella.

use std::time::Duration;

use sqlx::Row as _;
use uuid::Uuid;

use crate::Store;
use crate::error::ErrorStore;

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Artefacto reclamado para subir.
#[derive(Clone)]
pub struct SubidaPendiente {
    /// Artefacto.
    pub id: Uuid,
    /// Llave del objeto.
    pub llave_objeto: String,
    /// SHA-256 registrado.
    pub sha256: Vec<u8>,
    /// `Content-Type`.
    pub tipo_contenido: String,
    /// Bytes guardados en la base.
    pub contenido: Vec<u8>,
    /// Intentos (incluido este).
    pub intentos: i32,
    /// CUFE del documento (solo para logs).
    pub cufe: String,
    /// NIT del emisor (solo para logs).
    pub nit_emisor: String,
}

impl std::fmt::Debug for SubidaPendiente {
    // Sin el contenido.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubidaPendiente")
            .field("id", &self.id)
            .field("tamano", &self.contenido.len())
            .field("intentos", &self.intentos)
            .finish_non_exhaustive()
    }
}

/// Estado de las subidas pendientes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResumenSubidas {
    /// Artefactos aún no subidos.
    pub pendientes: i64,
    /// Pendientes con más de `atraso` desde su creación: **alarma**.
    pub atrasados: i64,
    /// Segundos desde la creación del pendiente más viejo (0 sin pendientes).
    pub antiguedad_segundos: i64,
}

impl Store {
    /// Reclama hasta `lote` artefactos pendientes de subir (lease `lease`).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn reclamar_subidas(
        &self,
        lote: i64,
        lease: Duration,
    ) -> Result<Vec<SubidaPendiente>, ErrorStore> {
        let filas = sqlx::query(
            "WITH elegidos AS (
                SELECT id FROM artefactos
                 WHERE subido_en IS NULL
                   AND (subida_reclamada_hasta IS NULL OR subida_reclamada_hasta < now())
                 ORDER BY creado_en
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED)
             UPDATE artefactos a
                SET subida_reclamada_hasta = now() + $2 * interval '1 millisecond',
                    subida_intentos = a.subida_intentos + 1
               FROM elegidos, documentos d, emisores e
              WHERE a.id = elegidos.id AND d.id = a.documento_id AND e.id = d.emisor_id
             RETURNING a.id, a.llave_objeto, a.sha256, a.tipo_contenido, a.contenido,
                       a.subida_intentos, d.cufe, e.nit",
        )
        .bind(lote)
        .bind(ms(lease))
        .fetch_all(self.pool())
        .await?;
        filas
            .iter()
            .map(|f| {
                Ok(SubidaPendiente {
                    id: f.try_get("id")?,
                    llave_objeto: f.try_get("llave_objeto")?,
                    sha256: f.try_get("sha256")?,
                    tipo_contenido: f.try_get("tipo_contenido")?,
                    contenido: f.try_get("contenido")?,
                    intentos: f.try_get("subida_intentos")?,
                    cufe: f.try_get("cufe")?,
                    nit_emisor: f.try_get("nit")?,
                })
            })
            .collect()
    }

    /// Confirma la subida de `ids` (una sola sentencia por lote); con
    /// `liberar`, borra `contenido` de la base. Idempotente: confirmar algo
    /// ya confirmado no cambia `subido_en`. Devuelve las filas tocadas.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn marcar_subidos(&self, ids: &[Uuid], liberar: bool) -> Result<u64, ErrorStore> {
        if ids.is_empty() {
            return Ok(0);
        }
        Ok(sqlx::query(
            "UPDATE artefactos
                SET subido_en = coalesce(subido_en, now()),
                    contenido = CASE WHEN $2 THEN NULL ELSE contenido END,
                    subida_reclamada_hasta = NULL,
                    subida_ultimo_error = NULL
              WHERE id = ANY($1)",
        )
        .bind(ids)
        .bind(liberar)
        .execute(self.pool())
        .await?
        .rows_affected())
    }

    /// Registra un fallo de subida: se reintenta después de `espera`.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn fallo_subida(
        &self,
        id: Uuid,
        espera: Duration,
        codigo: &str,
    ) -> Result<(), ErrorStore> {
        let codigo: String = codigo.chars().take(200).collect();
        sqlx::query(
            "UPDATE artefactos
                SET subida_reclamada_hasta = now() + $2 * interval '1 millisecond',
                    subida_ultimo_error = $3
              WHERE id = $1 AND subido_en IS NULL",
        )
        .bind(id)
        .bind(ms(espera))
        .bind(codigo)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Pendientes, atrasados (más de `atraso` sin subir) y antigüedad del
    /// más viejo. Usa el índice parcial de pendientes.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn resumen_subidas(&self, atraso: Duration) -> Result<ResumenSubidas, ErrorStore> {
        let f = sqlx::query(
            "SELECT count(*) AS pendientes,
                    count(*) FILTER (WHERE creado_en < now() - $1 * interval '1 millisecond')
                        AS atrasados,
                    coalesce(floor(extract(epoch FROM now() - min(creado_en)))::bigint, 0)
                        AS antiguedad
               FROM artefactos WHERE subido_en IS NULL",
        )
        .bind(ms(atraso))
        .fetch_one(self.pool())
        .await?;
        Ok(ResumenSubidas {
            pendientes: f.try_get("pendientes")?,
            atrasados: f.try_get("atrasados")?,
            antiguedad_segundos: f.try_get("antiguedad")?,
        })
    }
}
