//! Roles de Postgres y migraciones.
//!
//! 1. [`preparar_roles`] (con un rol administrador, una vez por despliegue y
//!    de forma idempotente): crea `fe_migrador`, `fe_api` y `fe_worker` sin superusuario,
//!    sin `CREATEDB`/`CREATEROLE`/`BYPASSRLS`, les fija la contraseña (leída
//!    de un Docker secret), crea el esquema `fe` con dueño `fe_migrador`,
//!    da `CONNECT` sobre la base y `USAGE` sobre el esquema a `fe_api` y
//!    `fe_worker`, y quita `CREATE` sobre `public`.
//! 2. [`migrar`] (como `fe_migrador`): aplica `migrations/`; la última
//!    sección de cada migración da a cada rol solo los privilegios que
//!    necesita (ver la cabecera de la migración inicial).
//!
//! Las contraseñas solo admiten `[A-Za-z0-9_-]` (16 a 128 caracteres): así
//! se pueden escribir como literal en `ALTER ROLE ... PASSWORD` (que no
//! admite parámetros) sin riesgo de inyección. No se registran nunca; ojo
//! con `log_statement = ddl|all` en el servidor, que sí las registraría.

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};
use zeroize::Zeroizing;

use crate::config::ConfigPg;
use crate::error::ErrorStore;
use crate::{MIGRACIONES, Store, version_esquema_esperada};

/// Rol dueño del esquema; aplica las migraciones.
pub const ROL_MIGRADOR: &str = "fe_migrador";
/// Rol de la API: emite y lee.
pub const ROL_API: &str = "fe_api";
/// Rol del worker: estados, outbox, artefactos y entrega.
pub const ROL_WORKER: &str = "fe_worker";
/// Rol de los respaldos: solo lee (`pg_read_all_data`).
pub const ROL_RESPALDO: &str = "fe_respaldo";
/// Esquema de la aplicación.
pub const ESQUEMA: &str = "fe";

/// Llave del `pg_advisory_xact_lock` que serializa la preparación de roles
/// (el candado vale dentro de una misma base).
const CANDADO_ROLES: i64 = 0x6665_726f_6c65_7300; // "feroles\0"

fn clave_valida(c: &str) -> bool {
    (16..=128).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Identificador SQL entre comillas dobles.
fn identificador(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// Contraseñas de los roles (Docker secrets).
pub struct ClavesRoles<'a> {
    /// `fe_migrador`.
    pub migrador: &'a SecretString,
    /// `fe_api`.
    pub api: &'a SecretString,
    /// `fe_worker`.
    pub worker: &'a SecretString,
    /// `fe_respaldo`; sin ella no se crea el rol.
    pub respaldo: Option<&'a SecretString>,
}

/// Crea o actualiza los roles `fe_migrador`, `fe_api` y `fe_worker` y el
/// esquema `fe` en la base de `admin`.
///
/// # Errors
/// [`ErrorStore::Configuracion`] si una contraseña no cumple el formato;
/// [`ErrorStore::Bd`].
pub async fn preparar_roles(admin: &ConfigPg, claves: &ClavesRoles<'_>) -> Result<(), ErrorStore> {
    let mut roles = vec![
        (ROL_MIGRADOR, claves.migrador),
        (ROL_API, claves.api),
        (ROL_WORKER, claves.worker),
    ];
    roles.extend(claves.respaldo.map(|c| (ROL_RESPALDO, c)));
    for (_, c) in &roles {
        if !clave_valida(c.expose_secret()) {
            return Err(ErrorStore::Configuracion(
                "las contraseñas de los roles deben tener 16 a 128 caracteres [A-Za-z0-9_-]".into(),
            ));
        }
    }
    let mut conn = PgConnection::connect_with(&admin.opciones()).await?;
    let mut tx = conn.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(CANDADO_ROLES)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(
        "DO $$ BEGIN
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fe_migrador') THEN
             CREATE ROLE fe_migrador LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
           END IF;
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fe_api') THEN
             CREATE ROLE fe_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 200;
           END IF;
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fe_worker') THEN
             CREATE ROLE fe_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 50;
           END IF;
         END $$;
         ALTER ROLE fe_migrador LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
         ALTER ROLE fe_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
         ALTER ROLE fe_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;",
    )
    .execute(&mut *tx)
    .await?;
    let base = identificador(&admin.base);
    if claves.respaldo.is_some() {
        // Los permisos son solo de lectura; `default_transaction_read_only`
        // evita además escrituras por descuido (la sesión puede quitarlo).
        sqlx::raw_sql(AssertSqlSafe(format!(
            "DO $$ BEGIN
               IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fe_respaldo') THEN
                 CREATE ROLE fe_respaldo LOGIN;
               END IF;
             END $$;
             ALTER ROLE fe_respaldo LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT CONNECTION LIMIT 5;
             ALTER ROLE fe_respaldo SET default_transaction_read_only = on;
             GRANT pg_read_all_data TO fe_respaldo;
             GRANT CONNECT ON DATABASE {base} TO fe_respaldo;"
        )))
        .execute(&mut *tx)
        .await?;
    }
    for (rol, clave) in roles {
        // Validada arriba: solo [A-Za-z0-9_-].
        let sql = Zeroizing::new(format!(
            "ALTER ROLE {rol} PASSWORD '{}'",
            clave.expose_secret()
        ));
        sqlx::raw_sql(AssertSqlSafe(sql.as_str()))
            .execute(&mut *tx)
            .await?;
    }
    let ddl = format!(
        "REVOKE ALL ON DATABASE {base} FROM PUBLIC;
         GRANT CONNECT ON DATABASE {base} TO fe_migrador, fe_api, fe_worker;
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;
         CREATE SCHEMA IF NOT EXISTS fe AUTHORIZATION fe_migrador;
         ALTER SCHEMA fe OWNER TO fe_migrador;
         REVOKE ALL ON SCHEMA fe FROM PUBLIC;
         GRANT USAGE ON SCHEMA fe TO fe_api, fe_worker;"
    );
    sqlx::raw_sql(AssertSqlSafe(ddl)).execute(&mut *tx).await?;
    tx.commit().await?;
    conn.close().await?;
    tracing::info!(
        migrador = ROL_MIGRADOR,
        api = ROL_API,
        worker = ROL_WORKER,
        "roles y esquema preparados"
    );
    Ok(())
}

/// Aplica las migraciones pendientes como `fe_migrador`.
///
/// # Errors
/// [`ErrorStore::Migracion`] o [`ErrorStore::Bd`].
pub async fn migrar(migrador: &ConfigPg) -> Result<(), ErrorStore> {
    let mut conn = PgConnection::connect_with(&migrador.opciones()).await?;
    MIGRACIONES.run(&mut conn).await?;
    conn.close().await?;
    tracing::info!(
        version = version_esquema_esperada(),
        "migraciones aplicadas"
    );
    Ok(())
}

impl Store {
    /// Comprueba la conexión y que el esquema esté en la versión que espera
    /// el binario (`/ready`).
    ///
    /// # Errors
    /// [`ErrorStore::EsquemaDesactualizado`] o [`ErrorStore::Bd`].
    pub async fn verificar_esquema(&self) -> Result<(), ErrorStore> {
        let aplicada: i64 = sqlx::query_scalar(
            "SELECT coalesce(max(version), 0)::bigint FROM _sqlx_migrations WHERE success",
        )
        .fetch_one(self.pool())
        .await?;
        let esperada = version_esquema_esperada();
        if aplicada == esperada {
            Ok(())
        } else {
            Err(ErrorStore::EsquemaDesactualizado { aplicada, esperada })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formato_de_claves() {
        assert!(clave_valida("abcdefABCDEF0123-_"));
        assert!(!clave_valida("corta"));
        assert!(!clave_valida("con'comilla-0123456789"));
        assert!(!clave_valida("con espacio 0123456789"));
        assert!(!clave_valida(&"a".repeat(129)));
    }

    #[test]
    fn identificadores_entre_comillas() {
        assert_eq!(identificador("fe"), "\"fe\"");
        assert_eq!(identificador("a\"b"), "\"a\"\"b\"");
    }
}
