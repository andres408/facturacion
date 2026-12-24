//! Conexión a Postgres. La contraseña nunca viene en una URL ni en una
//! variable de entorno: se lee de un archivo de secreto (Docker secret).

use std::path::PathBuf;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

use crate::error::ErrorStore;

/// Modo TLS hacia Postgres.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModoSsl {
    /// Sin TLS (solo la red interna del compose de desarrollo).
    Desactivado,
    /// TLS obligatorio sin verificar el certificado.
    Requerido,
    /// TLS con verificación de la CA y del nombre del servidor (producción).
    VerificarCompleto,
}

impl ModoSsl {
    /// Interpreta `disable`, `require` o `verify-full`.
    ///
    /// # Errors
    /// [`ErrorStore::Configuracion`] con otro valor.
    pub fn desde_texto(v: &str) -> Result<Self, ErrorStore> {
        match v {
            "disable" => Ok(Self::Desactivado),
            "require" => Ok(Self::Requerido),
            "verify-full" => Ok(Self::VerificarCompleto),
            _ => Err(ErrorStore::Configuracion(
                "modo SSL de Postgres inválido (disable, require, verify-full)".into(),
            )),
        }
    }
}

/// Parámetros de conexión. `Debug` no muestra la contraseña.
#[derive(Clone)]
pub struct ConfigPg {
    /// Servidor.
    pub host: String,
    /// Puerto.
    pub puerto: u16,
    /// Base de datos.
    pub base: String,
    /// Usuario (rol).
    pub usuario: String,
    /// Contraseña (`None`: sin contraseña, p. ej. `trust` en un CI efímero).
    pub clave: Option<SecretString>,
    /// TLS.
    pub ssl: ModoSsl,
    /// CA para `verify-full`.
    pub ca: Option<PathBuf>,
    /// Conexiones máximas del pool.
    pub pool_max: u32,
    /// Conexiones que el pool mantiene abiertas aunque no haya tráfico (0:
    /// ninguna). Evita que un pico de emisión pague de golpe la
    /// apertura y la autenticación de muchas conexiones.
    pub pool_min: u32,
    /// Espera máxima por una conexión libre del pool.
    pub espera_conexion: Duration,
    /// `statement_timeout` de cada sesión.
    pub timeout_sentencia: Duration,
    /// `idle_in_transaction_session_timeout`: corta una transacción
    /// olvidada (y libera el bloqueo del rango de numeración).
    pub timeout_transaccion_inactiva: Duration,
    /// `lock_timeout`: espera máxima por un bloqueo (rango, cabeza de la
    /// auditoría, llave de idempotencia).
    pub timeout_bloqueo: Duration,
    /// `application_name`.
    pub aplicacion: String,
}

impl std::fmt::Debug for ConfigPg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigPg")
            .field("host", &self.host)
            .field("puerto", &self.puerto)
            .field("base", &self.base)
            .field("usuario", &self.usuario)
            .field("clave", &self.clave.as_ref().map(|_| "[REDACTADA]"))
            .field("ssl", &self.ssl)
            .field("pool_max", &self.pool_max)
            .finish_non_exhaustive()
    }
}

impl ConfigPg {
    /// Configuración con valores por defecto para `usuario` en `host`. TLS
    /// por defecto `verify-full` (producción); desarrollo y pruebas lo
    /// desactivan de forma explícita.
    #[must_use]
    pub fn nueva(host: &str, base: &str, usuario: &str, clave: Option<SecretString>) -> Self {
        Self {
            host: host.to_owned(),
            puerto: 5432,
            base: base.to_owned(),
            usuario: usuario.to_owned(),
            clave,
            ssl: ModoSsl::VerificarCompleto,
            ca: None,
            pool_max: 16,
            pool_min: 0,
            espera_conexion: Duration::from_secs(3),
            timeout_sentencia: Duration::from_secs(10),
            timeout_transaccion_inactiva: Duration::from_secs(30),
            timeout_bloqueo: Duration::from_secs(5),
            aplicacion: "fe".to_owned(),
        }
    }

    /// Opciones de conexión de `sqlx` (sin leer `PG*` ni `.pgpass` del
    /// entorno) con `search_path = fe` y los timeouts de sesión.
    #[must_use]
    pub fn opciones(&self) -> PgConnectOptions {
        let ms = |d: Duration| format!("{}ms", d.as_millis());
        let mut o = PgConnectOptions::new_without_pgpass()
            .host(&self.host)
            .port(self.puerto)
            .database(&self.base)
            .username(&self.usuario)
            .application_name(&self.aplicacion)
            .ssl_mode(match self.ssl {
                ModoSsl::Desactivado => PgSslMode::Disable,
                ModoSsl::Requerido => PgSslMode::Require,
                ModoSsl::VerificarCompleto => PgSslMode::VerifyFull,
            })
            .options([
                ("search_path", "fe".to_owned()),
                ("statement_timeout", ms(self.timeout_sentencia)),
                (
                    "idle_in_transaction_session_timeout",
                    ms(self.timeout_transaccion_inactiva),
                ),
                ("lock_timeout", ms(self.timeout_bloqueo)),
                ("timezone", "UTC".to_owned()),
            ]);
        if let Some(c) = &self.clave {
            o = o.password(c.expose_secret());
        }
        if let Some(ca) = &self.ca {
            o = o.ssl_root_cert(ca);
        }
        o
    }

    /// Pool que conecta al primer uso (el proceso arranca aunque la base no
    /// esté lista; `/ready` lo refleja).
    #[must_use]
    pub fn pool_perezoso(&self) -> PgPool {
        self.opciones_pool().connect_lazy_with(self.opciones())
    }

    /// Pool conectado.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn conectar(&self) -> Result<PgPool, ErrorStore> {
        Ok(self.opciones_pool().connect_with(self.opciones()).await?)
    }

    fn opciones_pool(&self) -> PgPoolOptions {
        PgPoolOptions::new()
            .max_connections(self.pool_max)
            .min_connections(self.pool_min.min(self.pool_max))
            .acquire_timeout(self.espera_conexion)
            .idle_timeout(Some(Duration::from_secs(300)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_no_muestra_la_clave() {
        let c = ConfigPg::nueva(
            "h",
            "b",
            "u",
            Some(SecretString::from("valor-que-no-debe-salir")),
        );
        let s = format!("{c:?}");
        assert!(!s.contains("valor-que-no-debe-salir"));
        assert!(s.contains("REDACTADA"));
    }

    #[test]
    fn modos_ssl() {
        assert_eq!(
            ModoSsl::desde_texto("verify-full").ok(),
            Some(ModoSsl::VerificarCompleto)
        );
        assert!(ModoSsl::desde_texto("prefer").is_err());
    }
}
