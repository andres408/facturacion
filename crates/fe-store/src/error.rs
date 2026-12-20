//! Errores tipados de la persistencia. Los mensajes no incluyen PII ni
//! valores de secretos.

use crate::modelo::{ClaseDocumento, EstadoDocumento};

/// Error de `fe-store`.
#[derive(Debug, thiserror::Error)]
pub enum ErrorStore {
    /// El rango vigente de la clase está agotado (`siguiente > hasta`).
    #[error("rango de numeración agotado para {0}")]
    RangoAgotado(ClaseDocumento),
    /// No hay rango activo y vigente para la clase (y el prefijo pedido).
    #[error("no hay rango de numeración vigente para {0}")]
    SinRangoVigente(ClaseDocumento),
    /// Transición de estado no permitida o el estado actual no es el esperado.
    #[error("transición de estado no permitida: {de} -> {a}")]
    TransicionInvalida {
        /// Estado esperado.
        de: EstadoDocumento,
        /// Estado pedido.
        a: EstadoDocumento,
    },
    /// No existe el registro.
    #[error("no encontrado")]
    NoEncontrado,
    /// Violación de unicidad (número, CUFE, llave de objeto...).
    #[error("registro duplicado ({0})")]
    Duplicado(String),
    /// La cadena de auditoría no verifica.
    #[error("auditoría alterada en la secuencia {secuencia}: {motivo}")]
    AuditoriaAlterada {
        /// Primera secuencia que no verifica (0: la cabeza).
        secuencia: i64,
        /// Qué falló.
        motivo: &'static str,
    },
    /// El trabajo del outbox ya no pertenece a este worker (lease vencido).
    #[error("el lease del outbox se perdió")]
    LeasePerdido,
    /// Error de cifrado de PII (sin detalles).
    #[error("error de cifrado de datos personales: {0}")]
    Pii(&'static str),
    /// Configuración inválida.
    #[error("configuración inválida: {0}")]
    Configuracion(String),
    /// Valor en la base que no corresponde al modelo.
    #[error("dato inválido en la base: {0}")]
    DatoInvalido(&'static str),
    /// La versión del esquema no es la que espera el binario.
    #[error("esquema en la versión {aplicada}, se espera {esperada}")]
    EsquemaDesactualizado {
        /// Versión aplicada.
        aplicada: i64,
        /// Versión esperada.
        esperada: i64,
    },
    /// Error de la base de datos.
    #[error("error de base de datos: {0}")]
    Bd(#[source] sqlx::Error),
    /// Error de migración.
    #[error("error de migración: {0}")]
    Migracion(#[from] sqlx::migrate::MigrateError),
}

impl From<sqlx::Error> for ErrorStore {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e
            && db.is_unique_violation()
        {
            return Self::Duplicado(db.constraint().unwrap_or("única").to_owned());
        }
        Self::Bd(e)
    }
}

impl ErrorStore {
    /// Código SQLSTATE si es un error de la base.
    #[must_use]
    pub fn sqlstate(&self) -> Option<String> {
        match self {
            Self::Bd(sqlx::Error::Database(db)) => db.code().map(|c| c.into_owned()),
            _ => None,
        }
    }

    /// `true` si es una falta de privilegios (SQLSTATE 42501).
    #[must_use]
    pub fn es_permiso_denegado(&self) -> bool {
        self.sqlstate().as_deref() == Some("42501")
    }
}
