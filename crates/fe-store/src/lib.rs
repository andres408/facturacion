//! `fe-store`: persistencia en PostgreSQL 17 con `sqlx`.
//!
//! # Esquema (`migrations/`, esquema `fe`)
//!
//! | Tabla | Contenido |
//! | --- | --- |
//! | `emisores` | NIT, datos del RUT (JSON de [`fe_domain::Tercero`]), ambiente y **referencia** al SoftwareID/PIN |
//! | `rangos_numeracion` | clase, prefijo, resolución, `desde`/`hasta`, contador `siguiente`, vigencia y **referencia** a la clave técnica |
//! | `adquirentes` | PII mínima cifrada ([`pii`]) y HMAC de la identificación |
//! | `documentos` | clase, tipo, número, CUFE, estado ([`EstadoDocumento`]) y totales |
//! | `artefactos` | llave del objeto en MinIO y SHA-256 (XML firmado, ApplicationResponse, ...) |
//! | `outbox` | eventos para el worker ([`outbox`]) |
//! | `idempotencia` | llave, hash de la petición y respuesta guardada |
//! | `auditoria`, `auditoria_cadenas` | auditoría solo-inserción encadenada ([`auditoria`]) |
//! | `consecutivos_archivo`, `archivos_documento` | nombres de archivo de la DIAN por emisor, tipo y año ([`entrega`]) |
//! | `entregas` | correo al adquirente: estado e idempotencia ([`entrega`]) |
//! | `periodos_contingencia`, `documentos_contingencia`, `entregas_contingencia` | modo contingencia tipo 03 y su transmisión posterior ([`contingencia`]) |
//!
//! # Decisiones
//!
//! - **Consultas no macro** (`sqlx::query` + `bind`) en lugar de `query!`:
//!   `query!` exige una base viva o la caché `.sqlx/` (que hay que regenerar
//!   con `cargo sqlx prepare` en cada cambio y que se desincroniza en
//!   silencio con `SQLX_OFFLINE`), y la imagen de CI no trae `sqlx-cli`. A
//!   cambio, **cada consulta** de este crate se ejecuta en las pruebas de
//!   integración contra Postgres real (`tests/`), así que un error de SQL o
//!   de tipos rompe el CI igual que lo haría `query!`. La macro solo se usa
//!   para `sqlx::migrate!` (migraciones embebidas en el binario).
//! - **Consecutivos sin huecos**: [`EmisionEnCurso::asignar_numero`] toma el
//!   rango con `SELECT ... FOR UPDATE` y avanza su contador en la **misma
//!   transacción** que inserta el documento. Si la transacción no se
//!   confirma, el contador vuelve atrás y el número no se consume. Nunca una
//!   `SEQUENCE` (no son transaccionales y dejan huecos). Costo: la emisión se
//!   serializa por rango mientras dura la transacción.
//! - **Roles**: [`bootstrap::preparar_roles`] (con un administrador) crea
//!   `fe_migrador` (dueño del esquema, aplica las migraciones), `fe_api`
//!   (numera y emite; no cambia estados ni toca leases; no puede leer la PII
//!   cifrada) y `fe_worker` (estados, outbox, artefactos de la DIAN, correo
//!   del adquirente, purga de idempotencia; no numera). Un trigger impide
//!   que `siguiente` avance de otra forma que de a uno, y otro exige que el
//!   documento caiga en `[desde, hasta]` y en la vigencia de su rango.
//! - **Rechazados**: `rechazado` es terminal. Un documento rechazado no se
//!   reenvía con el mismo número: se emite uno nuevo (como `fe-cli` en la
//!   Fase 4); el número rechazado queda consumido y auditado.
//! - **Secretos**: la clave técnica, el PIN y el SoftwareID no se guardan;
//!   solo su referencia (`clave_tecnica_ref`, `secretos_ref`).
//! - **Logs**: este crate solo registra identificadores (id de documento,
//!   CUFE, NIT del emisor) y códigos; nunca PII ni XML.
#![forbid(unsafe_code)]

pub mod admin;
pub mod almacen;
pub mod auditoria;
pub mod bootstrap;
mod config;
mod consultas;
pub mod contingencia;
mod emision;
pub mod entrega;
mod error;
mod modelo;
pub mod outbox;
pub mod pii;
#[cfg(feature = "pruebas")]
pub mod pruebas;
pub mod radian;
pub mod subidas;

pub use config::{ConfigPg, ModoSsl};
pub use emision::{EmisionEnCurso, EstadoIdempotencia, InicioEmision, RespuestaGuardada};
pub use error::ErrorStore;
pub use modelo::{
    Artefacto, ClaseDocumento, DocumentoGuardado, Emisor, EstadoDocumento, EventoOutbox,
    FacturaReferenciable, NuevoArtefacto, NuevoDocumento, NuevoEmisor, NuevoRango, NumeroAsignado,
    TipoArtefacto,
};

use sqlx::PgPool;

/// `sqlx` re-exportado (los llamadores clasifican sus errores sin depender
/// de otra versión).
pub use sqlx;

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Migraciones embebidas (`migrations/`).
pub static MIGRACIONES: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Versión de esquema más reciente que conoce este binario.
#[must_use]
pub fn version_esquema_esperada() -> i64 {
    MIGRACIONES
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or_default()
}

/// Repositorio sobre un pool de conexiones (del rol `fe_api` o `fe_worker`).
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Envuelve un pool existente.
    #[must_use]
    pub fn nuevo(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Pool subyacente.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-store");
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn hay_migraciones_embebidas() {
        assert!(version_esquema_esperada() >= 20_261_219_000_001);
    }
}
