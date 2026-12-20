//! `fe-cli`: herramienta de habilitación ante la DIAN.
//!
//! - `fe-cli test-set`: genera el set de pruebas (facturas, notas crédito y
//!   notas débito con datos variados), corre el checklist previo, lo envía
//!   con `SendTestSetAsync` en dos tandas (primero las facturas; las notas
//!   después, referenciando facturas **ya aceptadas** con su CUFE real),
//!   consulta `GetStatusZip` hasta el resultado final y guarda cada
//!   respuesta en el directorio de salida (permisos `0700`/`0600`).
//! - `fe-cli numeracion`: `GetNumberingRange`; no imprime la clave técnica
//!   (`--guardar-clave ARCHIVO` la escribe en un archivo `0600`).
//! - `fe-cli estado <trackId>`: `GetStatus` (o `GetStatusZip` con `--zip`).
//!
//! `--simulado` (feature `simulado`): servidor DIAN simulado en
//! `127.0.0.1`, PKI de prueba y secretos ficticios en memoria; lo usa el CI.
//!
//! Configuración (sin secretos): un JSON ([`config::Config`]). Los secretos
//! vienen de archivos o de Vault KV ([`fe_dian::secretos`]).
//!
//! Códigos de salida: `0` todo aceptado, `1` hubo rechazos (quedan marcados
//! para reenvío), `2` error o checklist fallido (no se envió nada).
#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

pub mod checklist;
pub mod config;
mod flujo;
pub mod salida;
pub mod set;
#[cfg(feature = "simulado")]
mod simulado;

pub use flujo::{ErrorCli, Resultado};

/// Línea de comandos.
#[derive(Debug, Parser)]
#[command(
    name = "fe-cli",
    version,
    about = "Habilitación DIAN: set de pruebas, numeración y estado"
)]
pub struct Cli {
    /// Configuración JSON (sin secretos). Obligatoria salvo con --simulado.
    #[arg(long, global = true, value_name = "ARCHIVO")]
    pub config: Option<PathBuf>,
    /// Usa el servidor DIAN simulado en 127.0.0.1 (requiere la feature `simulado`).
    #[arg(long, global = true)]
    pub simulado: bool,
    /// Subcomando.
    #[command(subcommand)]
    pub comando: Comando,
}

/// Subcomandos.
#[derive(Debug, Subcommand)]
pub enum Comando {
    /// Genera, verifica y envía el set de pruebas (SendTestSetAsync + GetStatusZip).
    TestSet(ArgsTestSet),
    /// Consulta los rangos de numeración (GetNumberingRange).
    Numeracion(ArgsNumeracion),
    /// Consulta el estado de un documento o de un ZIP.
    Estado(ArgsEstado),
}

/// Argumentos de `test-set`.
#[derive(Debug, Clone, Args)]
pub struct ArgsTestSet {
    /// Facturas del set (por defecto 6, ver docs/habilitacion.md).
    #[arg(long, default_value_t = 6)]
    pub facturas: usize,
    /// Notas crédito.
    #[arg(long, default_value_t = 2)]
    pub notas_credito: usize,
    /// Notas débito.
    #[arg(long, default_value_t = 2)]
    pub notas_debito: usize,
    /// Directorio de salida (se crea con permisos 0700).
    #[arg(long, default_value = "salida-fe-cli", value_name = "DIR")]
    pub salida: PathBuf,
    /// Raíz del repositorio para validar con xmllint contra los XSD de
    /// docs/dian/caja y deploy/ci/xsd. Obligatoria salvo con --simulado.
    #[arg(long, value_name = "DIR")]
    pub xsd_raiz: Option<PathBuf>,
    /// Espera entre consultas de GetStatusZip, en milisegundos.
    #[arg(long, default_value_t = 5000)]
    pub intervalo_ms: u64,
    /// Consultas máximas de GetStatusZip por tanda.
    #[arg(long, default_value_t = 60)]
    pub max_consultas: u32,
    /// Lote sin respuesta (timeout o 5xx tras enviar; no se reenvía):
    /// espera entre consultas de GetStatus por CUFE, en milisegundos.
    #[arg(long, default_value_t = 30_000)]
    pub reconciliacion_ms: u64,
    /// Lote sin respuesta: consultas máximas de GetStatus por documento.
    #[arg(long, default_value_t = 20)]
    pub reconciliacion_consultas: u32,
    /// Solo genera y verifica (checklist); no envía. Los números usados
    /// quedan reservados en `estado.json`.
    #[arg(long)]
    pub sin_enviar: bool,
}

/// Argumentos de `numeracion`.
#[derive(Debug, Clone, Args)]
pub struct ArgsNumeracion {
    /// Guarda la clave técnica del rango configurado (mismo prefijo y
    /// resolución que `numeracion` del JSON) en este archivo (0600, no
    /// sobrescribe) para cargarla luego en Vault o en secrets/.
    #[arg(long, value_name = "ARCHIVO")]
    pub guardar_clave: Option<PathBuf>,
}

/// Argumentos de `estado`.
#[derive(Debug, Clone, Args)]
pub struct ArgsEstado {
    /// CUFE/CUDE, TrackId o ZipKey.
    pub track_id: String,
    /// Consulta un ZIP (GetStatusZip) en lugar de un documento.
    #[arg(long)]
    pub zip: bool,
    /// Guarda el ApplicationResponse en este directorio.
    #[arg(long, value_name = "DIR")]
    pub salida: Option<PathBuf>,
}

/// Ejecuta la línea de comandos.
///
/// # Errors
/// [`ErrorCli`].
pub async fn ejecutar(cli: Cli) -> Result<Resultado, ErrorCli> {
    flujo::ejecutar(cli).await
}
