//! Arnés de pruebas de integración contra un Postgres **real** y efímero
//! (feature `pruebas`; nunca en producción).
//!
//! Variables:
//!
//! | Variable | Uso |
//! | --- | --- |
//! | `FE_PG_PRUEBAS_HOST` | servidor; sin ella las pruebas de base se omiten |
//! | `FE_PG_PRUEBAS_PUERTO` | puerto (5432) |
//! | `FE_PG_PRUEBAS_USUARIO` | superusuario del contenedor efímero (`postgres`) |
//! | `FE_PG_PRUEBAS_CLAVE_ARCHIVO` | archivo con su contraseña (opcional: `trust`) |
//! | `FE_PG_PRUEBAS_EXIGIR` | `1`: sin servidor, la prueba **falla** en vez de omitirse (CI) |
//!
//! Cada prueba crea su propia base (`fe_prueba_<uuid>`), prepara los roles
//! `fe_migrador`/`fe_api`/`fe_worker` con contraseñas aleatorias del proceso y aplica las
//! migraciones. El contenedor se borra al terminar (`scripts/ci-local.sh`).

use std::path::Path;
use std::sync::OnceLock;

use secrecy::SecretString;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};
use time::{Date, Duration as Dias, OffsetDateTime};
use uuid::Uuid;

use crate::Store;
use crate::bootstrap::{ClavesRoles, ROL_API, ROL_MIGRADOR, ROL_WORKER, migrar, preparar_roles};
use crate::config::ConfigPg;
use crate::modelo::{ClaseDocumento, NuevoEmisor, NuevoRango};

/// Base de prueba lista: pools de los roles api, worker y migrador, y la
/// configuración del administrador (para simular alteraciones).
#[derive(Debug, Clone)]
pub struct BdPrueba {
    /// Nombre de la base.
    pub base: String,
    /// Store con el rol `fe_api`.
    pub api: Store,
    /// Store con el rol `fe_worker`.
    pub worker: Store,
    /// Store con el rol `fe_migrador` (altas administrativas).
    pub migrador: Store,
    /// Configuración del superusuario sobre esta base.
    pub admin: ConfigPg,
    /// Configuración del rol api (para pools con otro tamaño).
    pub cfg_api: ConfigPg,
    /// Configuración del rol worker.
    pub cfg_worker: ConfigPg,
}

fn claves() -> &'static (String, String, String) {
    static C: OnceLock<(String, String, String)> = OnceLock::new();
    C.get_or_init(|| {
        (
            Uuid::new_v4().simple().to_string(),
            Uuid::new_v4().simple().to_string(),
            Uuid::new_v4().simple().to_string(),
        )
    })
}

fn admin_desde_entorno(base: &str) -> Option<ConfigPg> {
    let host = std::env::var("FE_PG_PRUEBAS_HOST").ok()?;
    let usuario = std::env::var("FE_PG_PRUEBAS_USUARIO").unwrap_or_else(|_| "postgres".into());
    let clave = std::env::var("FE_PG_PRUEBAS_CLAVE_ARCHIVO").ok().map(|r| {
        let t = std::fs::read_to_string(Path::new(&r)).unwrap_or_default();
        SecretString::from(t.trim())
    });
    let mut c = ConfigPg::nueva(&host, base, &usuario, clave);
    // Contenedor efímero en una red propia: sin TLS, explícito.
    c.ssl = crate::config::ModoSsl::Desactivado;
    if let Some(p) = std::env::var("FE_PG_PRUEBAS_PUERTO")
        .ok()
        .and_then(|p| p.parse().ok())
    {
        c.puerto = p;
    }
    c.pool_max = 24;
    Some(c)
}

/// Crea una base de prueba nueva. `None` si no hay servidor configurado (la
/// prueba se omite), salvo con `FE_PG_PRUEBAS_EXIGIR=1`, que hace fallar.
///
/// # Panics
/// Si el servidor está configurado y falla la preparación, o si falta y se
/// exige.
#[allow(clippy::panic, clippy::expect_used)]
pub async fn bd() -> Option<BdPrueba> {
    let Some(raiz) = admin_desde_entorno("postgres") else {
        assert!(
            std::env::var("FE_PG_PRUEBAS_EXIGIR").as_deref() != Ok("1"),
            "FE_PG_PRUEBAS_EXIGIR=1 pero falta FE_PG_PRUEBAS_HOST"
        );
        eprintln!("omitida: sin FE_PG_PRUEBAS_HOST (Postgres de prueba)");
        return None;
    };
    let base = format!("fe_prueba_{}", Uuid::new_v4().simple());
    let mut conn = PgConnection::connect_with(&raiz.opciones())
        .await
        .expect("conexión de administrador");
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {base}")))
        .execute(&mut conn)
        .await
        .expect("CREATE DATABASE");
    conn.close().await.ok();

    let admin = ConfigPg {
        base: base.clone(),
        ..raiz.clone()
    };
    let (c_mig, c_api, c_worker) = claves();
    // Los roles son del clúster y el candado de `preparar_roles` es por base:
    // se serializa dentro del proceso.
    static ROLES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _turno = ROLES.lock().await;
    preparar_roles(
        &admin,
        &ClavesRoles {
            migrador: &SecretString::from(c_mig.as_str()),
            api: &SecretString::from(c_api.as_str()),
            worker: &SecretString::from(c_worker.as_str()),
            respaldo: None,
        },
    )
    .await
    .expect("preparar roles");
    drop(_turno);
    let cfg_mig = ConfigPg {
        usuario: ROL_MIGRADOR.into(),
        clave: Some(SecretString::from(c_mig.as_str())),
        ..admin.clone()
    };
    migrar(&cfg_mig).await.expect("migrar");
    let cfg_api = ConfigPg {
        usuario: ROL_API.into(),
        clave: Some(SecretString::from(c_api.as_str())),
        ..admin.clone()
    };
    let cfg_worker = ConfigPg {
        usuario: ROL_WORKER.into(),
        clave: Some(SecretString::from(c_worker.as_str())),
        ..admin.clone()
    };
    let api = Store::nuevo(cfg_api.conectar().await.expect("pool api"));
    let worker = Store::nuevo(cfg_worker.conectar().await.expect("pool worker"));
    let migrador = Store::nuevo(cfg_mig.conectar().await.expect("pool migrador"));
    Some(BdPrueba {
        base,
        api,
        worker,
        migrador,
        admin,
        cfg_api,
        cfg_worker,
    })
}

/// NIT ficticio y único por prueba (9 dígitos).
#[must_use]
pub fn nit_aleatorio() -> String {
    let n = Uuid::new_v4().as_u128() % 900_000_000;
    format!("{}", 100_000_000 + n)
}

/// Fecha de hoy en Colombia.
#[must_use]
pub fn hoy() -> Date {
    OffsetDateTime::now_utc()
        .to_offset(fe_domain::OFFSET_COLOMBIA)
        .date()
}

impl BdPrueba {
    /// Registra un emisor de prueba con `datos` (JSON del tercero).
    ///
    /// # Panics
    /// Si falla el alta.
    #[allow(clippy::expect_used)]
    pub async fn emisor(&self, nit: &str, datos: serde_json::Value) -> Uuid {
        self.migrador
            .registrar_emisor(&NuevoEmisor {
                nit: nit.to_owned(),
                datos,
                ambiente: 2,
                secretos_ref: "software-pruebas".into(),
            })
            .await
            .expect("alta de emisor")
    }

    /// Registra un rango vigente (hoy ± 1 año) de `desde` a `hasta`.
    ///
    /// # Panics
    /// Si falla el alta.
    #[allow(clippy::expect_used)]
    pub async fn rango(
        &self,
        emisor_id: Uuid,
        clase: ClaseDocumento,
        prefijo: &str,
        desde: i64,
        hasta: i64,
    ) -> Uuid {
        let hoy = hoy();
        let factura = clase == ClaseDocumento::Factura;
        self.migrador
            .registrar_rango(&NuevoRango {
                emisor_id,
                clase,
                prefijo: prefijo.to_owned(),
                resolucion: factura.then(|| "18760000001".to_owned()),
                desde,
                hasta,
                vigencia_desde: hoy.saturating_sub(Dias::days(365)),
                vigencia_hasta: hoy.saturating_add(Dias::days(365)),
                clave_tecnica_ref: factura.then(|| "rango-pruebas".to_owned()),
                contingencia: false,
            })
            .await
            .expect("alta de rango")
    }

    /// Registra un rango de **contingencia** de facturas (tipo 03; con
    /// resolución y sin clave técnica) vigente hoy ± 1 año.
    ///
    /// # Panics
    /// Si falla el alta.
    #[allow(clippy::expect_used)]
    pub async fn rango_contingencia(
        &self,
        emisor_id: Uuid,
        prefijo: &str,
        desde: i64,
        hasta: i64,
    ) -> Uuid {
        let hoy = hoy();
        self.migrador
            .registrar_rango(&NuevoRango {
                emisor_id,
                clase: ClaseDocumento::Factura,
                prefijo: prefijo.to_owned(),
                resolucion: Some("18760000099".to_owned()),
                desde,
                hasta,
                vigencia_desde: hoy.saturating_sub(Dias::days(365)),
                vigencia_hasta: hoy.saturating_add(Dias::days(365)),
                clave_tecnica_ref: None,
                contingencia: true,
            })
            .await
            .expect("alta de rango de contingencia")
    }

    /// Conexión del superusuario a esta base (para simular alteraciones).
    ///
    /// # Panics
    /// Si no conecta.
    #[allow(clippy::expect_used)]
    pub async fn conexion_admin(&self) -> PgConnection {
        PgConnection::connect_with(&self.admin.opciones())
            .await
            .expect("conexión admin")
    }
}
