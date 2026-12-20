//! Auditoría solo-inserción encadenada con SHA-256 (una cadena por emisor).
//!
//! - Cada fila guarda `hash = SHA-256(hash_anterior || evento)`, donde
//!   `evento` es el JSON canónico de [`EventoAuditoria`] (claves en orden,
//!   sin espacios) y `hash_anterior` el `hash` de la fila previa (32 ceros
//!   en la primera). La cabeza de cada cadena (`auditoria_cadenas`) guarda
//!   la última secuencia y el último hash, así que borrar la última fila
//!   también se detecta.
//! - El trigger `auditoria_encadenar` (SECURITY DEFINER) asigna secuencia y
//!   hashes y avanza la cabeza con `FOR UPDATE`: dos transacciones nunca
//!   bifurcan la cadena. Los roles `fe_api`/`fe_worker` solo tienen `SELECT, INSERT` sobre
//!   `auditoria` y `SELECT` sobre la cabeza; además un trigger rechaza
//!   `UPDATE`, `DELETE` y `TRUNCATE` incluso al dueño.
//! - Sin datos personales: los eventos solo llevan identificadores (id de
//!   documento, número, CUFE, NIT del emisor, id del cliente de la API),
//!   estados y hashes. Los valores son `&'static str` o identificadores
//!   tipados construidos por este crate; no hay texto libre del ERP.
//! - [`verificar_cadena`] recalcula todo en Rust, independiente del trigger.
//!   Corre en una transacción `REPEATABLE READ READ ONLY` (una instantánea).
//! - **Pendiente: anclaje externo de la cabeza.** Quien controle la base
//!   como superusuario puede reescribir la cadena entera y su cabeza de
//!   forma consistente. Para detectarlo hay que publicar periódicamente
//!   `(emisor, secuencia, ultimo_hash)` fuera de la base (objeto WORM en
//!   MinIO, log externo o sello de tiempo) y compararlo al verificar.

use std::collections::BTreeMap;

use aws_lc_rs::digest;
use serde::Serialize;
use sqlx::{PgConnection, PgPool, Row as _};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::error::ErrorStore;

/// Hash de la fila anterior a la primera.
pub const HASH_INICIAL: [u8; 32] = [0; 32];

/// Evento de auditoría.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoAuditoria {
    /// Emisor (cadena).
    pub emisor_id: Uuid,
    /// Tipo (`documento.emitido`, `documento.estado`, ...).
    pub tipo: &'static str,
    /// Entidad afectada.
    pub entidad_id: Option<Uuid>,
    /// Instante (UTC, truncado a microsegundos como en Postgres).
    pub ocurrido_en: OffsetDateTime,
    /// Datos (sin PII): claves y valores cortos.
    pub datos: BTreeMap<&'static str, String>,
}

#[derive(Serialize)]
struct Canonico<'a> {
    datos: &'a BTreeMap<&'static str, String>,
    emisor_id: String,
    entidad_id: Option<String>,
    ocurrido_en: String,
    tipo: &'a str,
}

/// Instante actual truncado a microsegundos (precisión de `timestamptz`).
#[must_use]
pub fn ahora_micros() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc();
    let micros = t.microsecond();
    t.replace_microsecond(micros).unwrap_or(t)
}

impl EventoAuditoria {
    /// Evento con el instante actual.
    #[must_use]
    pub fn nuevo(emisor_id: Uuid, tipo: &'static str, entidad_id: Option<Uuid>) -> Self {
        Self {
            emisor_id,
            tipo,
            entidad_id,
            ocurrido_en: ahora_micros(),
            datos: BTreeMap::new(),
        }
    }

    /// Agrega un dato (sin PII).
    #[must_use]
    pub fn con(mut self, clave: &'static str, valor: impl Into<String>) -> Self {
        self.datos.insert(clave, valor.into());
        self
    }

    /// JSON canónico: los bytes exactos que se encadenan.
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] si no se puede serializar.
    pub fn canonico(&self) -> Result<String, ErrorStore> {
        let c = Canonico {
            datos: &self.datos,
            emisor_id: self.emisor_id.to_string(),
            entidad_id: self.entidad_id.map(|u| u.to_string()),
            ocurrido_en: self
                .ocurrido_en
                .to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| ErrorStore::DatoInvalido("ocurrido_en"))?,
            tipo: self.tipo,
        };
        serde_json::to_string(&c).map_err(|_| ErrorStore::DatoInvalido("evento"))
    }
}

/// `SHA-256(anterior || evento)`.
#[must_use]
pub fn encadenar(anterior: &[u8], evento: &str) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(anterior);
    ctx.update(evento.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Inserta el evento en la transacción o conexión dada (el trigger lo
/// encadena). Tomar este paso **al final** de la transacción: bloquea la
/// cabeza de la cadena del emisor hasta el `COMMIT`.
///
/// # Errors
/// [`ErrorStore`].
pub async fn registrar(conn: &mut PgConnection, ev: &EventoAuditoria) -> Result<(), ErrorStore> {
    let evento = ev.canonico()?;
    sqlx::query(
        "INSERT INTO auditoria (emisor_id, ocurrido_en, tipo, entidad_id, evento)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(ev.emisor_id)
    .bind(ev.ocurrido_en)
    .bind(ev.tipo)
    .bind(ev.entidad_id)
    .bind(evento)
    .execute(conn)
    .await?;
    Ok(())
}

/// Resultado de una verificación correcta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InformeCadena {
    /// Eventos verificados.
    pub eventos: i64,
    /// Hash de la cabeza.
    pub ultimo_hash: [u8; 32],
}

#[derive(serde::Deserialize)]
struct Campos {
    emisor_id: String,
    entidad_id: Option<String>,
    ocurrido_en: String,
    tipo: String,
}

const LOTE: i64 = 1000;

/// Verifica la cadena completa del emisor: secuencias contiguas desde 1,
/// `hash_anterior` y `hash` de cada fila, coherencia entre las columnas y
/// el evento, y la cabeza.
///
/// # Errors
/// [`ErrorStore::AuditoriaAlterada`] con la primera secuencia que falla;
/// [`ErrorStore::Bd`].
pub async fn verificar_cadena(pool: &PgPool, emisor_id: Uuid) -> Result<InformeCadena, ErrorStore> {
    let alterada =
        |secuencia: i64, motivo: &'static str| ErrorStore::AuditoriaAlterada { secuencia, motivo };
    // Una sola instantánea para filas y cabeza: sin falsos positivos por
    // inserciones concurrentes durante la verificación.
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let mut anterior = HASH_INICIAL;
    let mut esperada: i64 = 1;
    loop {
        let filas = sqlx::query(
            "SELECT secuencia, ocurrido_en, tipo, entidad_id, evento, hash_anterior, hash
               FROM auditoria
              WHERE emisor_id = $1 AND secuencia >= $2
              ORDER BY secuencia
              LIMIT $3",
        )
        .bind(emisor_id)
        .bind(esperada)
        .bind(LOTE)
        .fetch_all(&mut *tx)
        .await?;
        let n = filas.len();
        for f in filas {
            let secuencia: i64 = f.try_get("secuencia")?;
            if secuencia != esperada {
                return Err(alterada(esperada, "falta una secuencia"));
            }
            let evento: String = f.try_get("evento")?;
            let hash_anterior: Vec<u8> = f.try_get("hash_anterior")?;
            let hash: Vec<u8> = f.try_get("hash")?;
            if hash_anterior != anterior {
                return Err(alterada(secuencia, "hash_anterior no coincide"));
            }
            let calculado = encadenar(&anterior, &evento);
            if hash != calculado {
                return Err(alterada(secuencia, "hash no coincide con el evento"));
            }
            let campos: Campos = serde_json::from_str(&evento)
                .map_err(|_| alterada(secuencia, "evento no es JSON canónico"))?;
            let ocurrido: OffsetDateTime = f.try_get("ocurrido_en")?;
            let tipo: String = f.try_get("tipo")?;
            let entidad: Option<Uuid> = f.try_get("entidad_id")?;
            let ocurrido_txt = ocurrido
                .to_offset(time::UtcOffset::UTC)
                .format(&Rfc3339)
                .map_err(|_| alterada(secuencia, "fecha"))?;
            if campos.emisor_id != emisor_id.to_string()
                || campos.tipo != tipo
                || campos.entidad_id != entidad.map(|u| u.to_string())
                || campos.ocurrido_en != ocurrido_txt
            {
                return Err(alterada(secuencia, "columnas distintas del evento"));
            }
            anterior = calculado;
            esperada = esperada.saturating_add(1);
        }
        if i64::try_from(n).unwrap_or(i64::MAX) < LOTE {
            break;
        }
    }
    let cabeza = sqlx::query(
        "SELECT ultima_secuencia, ultimo_hash FROM auditoria_cadenas WHERE emisor_id = $1",
    )
    .bind(emisor_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| alterada(0, "falta la cabeza de la cadena"))?;
    tx.rollback().await?;
    let ultima: i64 = cabeza.try_get("ultima_secuencia")?;
    let ultimo_hash: Vec<u8> = cabeza.try_get("ultimo_hash")?;
    let eventos = esperada.saturating_sub(1);
    if ultima != eventos || ultimo_hash != anterior {
        return Err(alterada(0, "la cabeza no coincide con la última fila"));
    }
    Ok(InformeCadena {
        eventos,
        ultimo_hash: anterior,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn canonico_estable_y_ordenado() {
        let e = Uuid::nil();
        let ev = EventoAuditoria {
            emisor_id: e,
            tipo: "documento.emitido",
            entidad_id: None,
            ocurrido_en: datetime!(2026-12-19 15:04:05.123456 UTC),
            datos: BTreeMap::new(),
        }
        .con("numero", "SETP1")
        .con("cufe", "ab");
        assert_eq!(
            ev.canonico().unwrap(),
            "{\"datos\":{\"cufe\":\"ab\",\"numero\":\"SETP1\"},\
             \"emisor_id\":\"00000000-0000-0000-0000-000000000000\",\
             \"entidad_id\":null,\"ocurrido_en\":\"2026-12-19T15:04:05.123456Z\",\
             \"tipo\":\"documento.emitido\"}"
        );
    }

    #[test]
    fn encadenar_es_sha256_de_la_concatenacion() {
        // SHA-256("abc") con anterior vacío (vector de FIPS 180-2).
        let h = encadenar(b"", "abc");
        assert_eq!(
            h[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(abc) = ba7816bf..."
        );
        assert_ne!(encadenar(&HASH_INICIAL, "a"), encadenar(&[1; 32], "a"));
    }

    #[test]
    fn ahora_sin_nanosegundos_extra() {
        let t = ahora_micros();
        assert_eq!(t.nanosecond() % 1000, 0);
    }
}
