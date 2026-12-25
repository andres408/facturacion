//! `fe-api admin`: emisores y rangos de numeración desde la línea de comandos.
//! Lo corre el operador en el servicio `fe-admin` del compose, con el rol
//! `fe_migrador` (`FE_PG_*` y `FE_PG_MIGRADOR_CLAVE_ARCHIVO`):
//!
//! ```text
//! docker compose run --rm fe-admin rango listar
//! ```
//!
//! Los secretos no pasan por aquí: se dan sus **referencias**. Las reglas
//! están en [`fe_store::admin`]; cada cambio queda en la auditoría con el
//! operador (`FE_OPERADOR`, por defecto `cli`).

use std::ffi::OsString;
use std::io::Read as _;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use fe_dian::proveedor::referencia_valida;
use fe_domain::Tercero;
use fe_store::admin::RangoRegistrado;
use fe_store::{ClaseDocumento, ConfigPg, NuevoEmisor, NuevoRango, Store};
use serde_json::Value;
use time::Date;
use time::macros::{date, format_description};
use uuid::Uuid;

/// Tope del JSON del emisor.
const MAX_DATOS: u64 = 64 * 1024;

/// Línea de comandos.
#[derive(Debug, Parser)]
#[command(name = "admin", about = "Emisores y rangos de numeración")]
pub struct Admin {
    /// Qué administrar.
    #[command(subcommand)]
    pub orden: Orden,
}

/// Grupos de órdenes.
#[derive(Debug, Subcommand)]
pub enum Orden {
    /// Emisores (facturadores)
    #[command(subcommand)]
    Emisor(OrdenEmisor),
    /// Rangos de numeración
    #[command(subcommand)]
    Rango(OrdenRango),
}

/// Ambiente de la DIAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AmbienteArg {
    /// Producción (`1`).
    Produccion,
    /// Habilitación (`2`).
    Pruebas,
}

/// Órdenes de emisor.
#[derive(Debug, Subcommand)]
pub enum OrdenEmisor {
    /// Lista los emisores
    Listar,
    /// Registra un emisor
    Crear {
        /// Datos del RUT en JSON (como `emisor` en deploy/fe-cli.ejemplo.json); `-` lee la entrada estándar
        #[arg(long, value_name = "ARCHIVO")]
        datos: String,
        /// Ambiente de la DIAN
        #[arg(long)]
        ambiente: AmbienteArg,
        /// Referencia del SoftwareID y el PIN (p. ej. software-1)
        #[arg(long, value_name = "REF", value_parser = referencia)]
        secretos_ref: String,
    },
    /// Cambia los datos del RUT o la referencia de secretos
    Actualizar {
        /// NIT sin dígito de verificación
        nit: String,
        /// Datos nuevos, completos; `-` lee la entrada estándar
        #[arg(long, value_name = "ARCHIVO", required_unless_present = "secretos_ref")]
        datos: Option<String>,
        /// Referencia nueva
        #[arg(long, value_name = "REF", value_parser = referencia)]
        secretos_ref: Option<String>,
    },
    /// Vuelve a permitir que emita
    Activar {
        /// NIT sin dígito de verificación
        nit: String,
    },
    /// Cierra la API para el emisor, también las consultas; lo ya emitido se sigue enviando
    Desactivar {
        /// NIT sin dígito de verificación
        nit: String,
    },
    /// Pasa de pruebas a producción (no se puede deshacer)
    PasarAProduccion {
        /// NIT sin dígito de verificación
        nit: String,
    },
}

/// Órdenes de rango.
#[derive(Debug, Subcommand)]
pub enum OrdenRango {
    /// Lista los rangos con lo que les queda
    Listar {
        /// Solo los de este NIT
        nit: Option<String>,
    },
    /// Registra un rango
    Crear(AltaRango),
    /// Vuelve a usar un rango
    Activar {
        /// Id del rango (ver `rango listar`)
        id: Uuid,
    },
    /// Deja de usar un rango
    Desactivar {
        /// Id del rango (ver `rango listar`)
        id: Uuid,
    },
    /// Elimina un rango que nunca se usó
    Eliminar {
        /// Id del rango (ver `rango listar`)
        id: Uuid,
    },
}

/// Clase de documento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClaseArg {
    /// Factura.
    Factura,
    /// Nota crédito.
    NotaCredito,
    /// Nota débito.
    NotaDebito,
}

/// Alta de rango. En las notas, la numeración es propia: sin resolución ni
/// clave técnica, y por defecto de 1 a 999999999 sin vencimiento práctico.
#[derive(Debug, Args)]
pub struct AltaRango {
    /// NIT del emisor, sin dígito de verificación
    nit: String,
    /// Clase de documento
    #[arg(long)]
    clase: ClaseArg,
    /// Prefijo (hasta 4 letras mayúsculas o dígitos); omítalo si no tiene
    #[arg(long, default_value = "", value_parser = prefijo)]
    prefijo: String,
    /// Número de la resolución (facturas)
    #[arg(long, value_parser = resolucion, required_if_eq("clase", "factura"))]
    resolucion: Option<String>,
    /// Primer número autorizado
    #[arg(
        long,
        default_value_t = 1,
        default_value_if("clase", "factura", None),
        required_if_eq("clase", "factura")
    )]
    desde: i64,
    /// Último número autorizado
    #[arg(
        long,
        default_value_t = 999_999_999,
        default_value_if("clase", "factura", None),
        required_if_eq("clase", "factura")
    )]
    hasta: i64,
    /// Primer número por usar, si los anteriores ya se usaron en otro sistema
    #[arg(long, value_name = "N")]
    siguiente: Option<i64>,
    /// Inicio de la vigencia, AAAA-MM-DD (notas: hoy)
    #[arg(long, value_name = "FECHA", value_parser = fecha, required_if_eq("clase", "factura"))]
    vigencia_desde: Option<Date>,
    /// Fin de la vigencia, AAAA-MM-DD (notas: 2099-12-31)
    #[arg(long, value_name = "FECHA", value_parser = fecha, required_if_eq("clase", "factura"))]
    vigencia_hasta: Option<Date>,
    /// Referencia de la clave técnica (p. ej. rango-1); no va en contingencia
    #[arg(long, value_name = "REF", value_parser = referencia)]
    clave_tecnica_ref: Option<String>,
    /// Rango de contingencia (facturas tipo 03)
    #[arg(long)]
    contingencia: bool,
}

fn referencia(v: &str) -> Result<String, String> {
    if referencia_valida(v) {
        Ok(v.to_owned())
    } else {
        Err("use minúsculas, dígitos, punto, guion o guion bajo".into())
    }
}

fn prefijo(v: &str) -> Result<String, String> {
    if v.len() <= 4
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        Ok(v.to_owned())
    } else {
        Err("hasta 4 letras mayúsculas o dígitos".into())
    }
}

fn resolucion(v: &str) -> Result<String, String> {
    if (1..=20).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()) {
        Ok(v.to_owned())
    } else {
        Err("solo dígitos, hasta 20".into())
    }
}

fn fecha(v: &str) -> Result<Date, String> {
    Date::parse(v, format_description!("[year]-[month]-[day]"))
        .map_err(|_| "use AAAA-MM-DD".to_owned())
}

/// Primer campo de `dado` que no quedó en `leido` (un nombre mal escrito).
fn campo_desconocido(dado: &Value, leido: &Value) -> Option<String> {
    let (Value::Object(d), Value::Object(l)) = (dado, leido) else {
        return None;
    };
    d.iter().find_map(|(k, v)| match l.get(k) {
        None if v.is_null() => None,
        None => Some(k.clone()),
        Some(x) => campo_desconocido(v, x).map(|c| format!("{k}.{c}")),
    })
}

/// Valida los datos del RUT: devuelve el NIT y el JSON que se guarda.
///
/// # Errors
/// Mensaje con lo que hay que corregir.
pub fn datos_emisor(texto: &str) -> Result<(String, Value), String> {
    let dado: Value = serde_json::from_str(texto).map_err(|e| format!("JSON inválido: {e}"))?;
    let t: Tercero =
        serde_json::from_str(texto).map_err(|e| format!("datos del emisor inválidos: {e}"))?;
    t.validar_como_emisor()
        .map_err(|e| format!("datos del emisor inválidos: {e}"))?;
    if t.identificacion.dv().is_none() {
        return Err("el emisor se identifica con NIT (tipo 31) y dígito de verificación".into());
    }
    let nit = t.identificacion.numero().to_owned();
    if nit.len() < 5 {
        return Err("el NIT debe tener entre 5 y 15 dígitos".into());
    }
    let leido = serde_json::to_value(&t).map_err(|e| e.to_string())?;
    match campo_desconocido(&dado, &leido) {
        Some(c) => Err(format!("campo desconocido: {c}")),
        None => Ok((nit, leido)),
    }
}

fn leer_datos(origen: &str) -> Result<(String, Value), String> {
    let mut texto = String::new();
    let r = if origen == "-" {
        std::io::stdin().take(MAX_DATOS).read_to_string(&mut texto)
    } else {
        std::fs::File::open(origen).and_then(|f| f.take(MAX_DATOS).read_to_string(&mut texto))
    };
    r.map_err(|e| format!("no se pudieron leer los datos: {e}"))?;
    datos_emisor(&texto)
}

/// Estado de un rango para el operador en la fecha `hoy`.
#[must_use]
pub fn estado_rango(r: &RangoRegistrado, hoy: Date) -> &'static str {
    if !r.activo {
        "inactivo"
    } else if r.siguiente > r.datos.hasta {
        "agotado"
    } else if hoy > r.datos.vigencia_hasta {
        "vencido"
    } else if hoy < r.datos.vigencia_desde {
        "futuro"
    } else {
        "vigente"
    }
}

fn fila_rango(r: &RangoRegistrado, hoy: Date) -> String {
    let d = &r.datos;
    [
        r.id.to_string(),
        r.nit.clone(),
        if d.contingencia {
            "contingencia".into()
        } else {
            d.clase.to_string()
        },
        if d.prefijo.is_empty() {
            "-".into()
        } else {
            d.prefijo.clone()
        },
        d.resolucion.clone().unwrap_or_else(|| "-".into()),
        d.desde.to_string(),
        d.hasta.to_string(),
        r.siguiente.to_string(),
        d.hasta
            .saturating_sub(r.siguiente)
            .saturating_add(1)
            .to_string(),
        d.vigencia_desde.to_string(),
        d.vigencia_hasta.to_string(),
        d.clave_tecnica_ref.clone().unwrap_or_else(|| "-".into()),
        estado_rango(r, hoy).into(),
    ]
    .join("\t")
}

async fn emisor(store: &Store, o: OrdenEmisor, quien: &str) -> Result<String, String> {
    let e = |e: fe_store::admin::ErrorAdmin| e.to_string();
    match o {
        OrdenEmisor::Listar => {
            let mut s = String::from("nit\tambiente\testado\tsecretos_ref\trazon_social");
            for x in store.listar_emisores().await.map_err(|e| e.to_string())? {
                let nombre: String = x.datos["razon_social"]
                    .as_str()
                    .unwrap_or("-")
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                s.push_str(&format!(
                    "\n{}\t{}\t{}\t{}\t{nombre}",
                    x.nit,
                    if x.ambiente == 1 {
                        "produccion"
                    } else {
                        "pruebas"
                    },
                    if x.activo { "activo" } else { "inactivo" },
                    x.secretos_ref,
                ));
            }
            Ok(s)
        }
        OrdenEmisor::Crear {
            datos,
            ambiente,
            secretos_ref,
        } => {
            let (nit, datos) = leer_datos(&datos)?;
            let nuevo = NuevoEmisor {
                nit: nit.clone(),
                datos,
                ambiente: if ambiente == AmbienteArg::Produccion {
                    1
                } else {
                    2
                },
                secretos_ref,
            };
            store.crear_emisor(&nuevo, quien).await.map_err(e)?;
            Ok(format!("emisor {nit} registrado"))
        }
        OrdenEmisor::Actualizar {
            nit,
            datos,
            secretos_ref,
        } => {
            let datos = match datos {
                Some(d) => {
                    let (otro, datos) = leer_datos(&d)?;
                    if otro != nit {
                        return Err(format!("los datos son del NIT {otro}, no de {nit}"));
                    }
                    Some(datos)
                }
                None => None,
            };
            store
                .actualizar_emisor(&nit, datos.as_ref(), secretos_ref.as_deref(), quien)
                .await
                .map_err(e)?;
            Ok(format!("emisor {nit} actualizado"))
        }
        OrdenEmisor::Activar { nit } => {
            store.activar_emisor(&nit, true, quien).await.map_err(e)?;
            Ok(format!("emisor {nit} activado"))
        }
        OrdenEmisor::Desactivar { nit } => {
            store.activar_emisor(&nit, false, quien).await.map_err(e)?;
            Ok(format!("emisor {nit} desactivado"))
        }
        OrdenEmisor::PasarAProduccion { nit } => {
            store.pasar_a_produccion(&nit, quien).await.map_err(e)?;
            Ok(format!(
                "emisor {nit} en producción: registre ahora sus rangos reales"
            ))
        }
    }
}

async fn rango(store: &Store, o: OrdenRango, hoy: Date, quien: &str) -> Result<String, String> {
    let e = |e: fe_store::admin::ErrorAdmin| e.to_string();
    match o {
        OrdenRango::Listar { nit } => {
            let mut s = String::from(
                "id\tnit\tclase\tprefijo\tresolucion\tdesde\thasta\tsiguiente\tquedan\t\
                 vigencia_desde\tvigencia_hasta\tclave_tecnica_ref\testado",
            );
            let rangos = store
                .listar_rangos(nit.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            for r in &rangos {
                s.push('\n');
                s.push_str(&fila_rango(r, hoy));
            }
            Ok(s)
        }
        OrdenRango::Crear(a) => {
            let nuevo = NuevoRango {
                emisor_id: Uuid::nil(), // lo pone `crear_rango` según el NIT
                clase: match a.clase {
                    ClaseArg::Factura => ClaseDocumento::Factura,
                    ClaseArg::NotaCredito => ClaseDocumento::NotaCredito,
                    ClaseArg::NotaDebito => ClaseDocumento::NotaDebito,
                },
                prefijo: a.prefijo,
                resolucion: a.resolucion,
                desde: a.desde,
                hasta: a.hasta,
                vigencia_desde: a.vigencia_desde.unwrap_or(hoy),
                vigencia_hasta: a.vigencia_hasta.unwrap_or(date!(2099 - 12 - 31)),
                clave_tecnica_ref: a.clave_tecnica_ref,
                contingencia: a.contingencia,
            };
            let id = store
                .crear_rango(&a.nit, &nuevo, a.siguiente, hoy, quien)
                .await
                .map_err(e)?;
            Ok(format!("rango {id} registrado"))
        }
        OrdenRango::Activar { id } => {
            store.activar_rango(id, true, quien).await.map_err(e)?;
            Ok(format!("rango {id} activado"))
        }
        OrdenRango::Desactivar { id } => {
            store.activar_rango(id, false, quien).await.map_err(e)?;
            Ok(format!("rango {id} desactivado"))
        }
        OrdenRango::Eliminar { id } => {
            store.eliminar_rango(id, quien).await.map_err(e)?;
            Ok(format!("rango {id} eliminado"))
        }
    }
}

/// Corre una orden ya interpretada.
///
/// # Errors
/// Mensaje para el operador, sin secretos.
pub async fn correr(store: &Store, a: Admin, hoy: Date, quien: &str) -> Result<String, String> {
    match a.orden {
        Orden::Emisor(o) => emisor(store, o, quien).await,
        Orden::Rango(o) => rango(store, o, hoy, quien).await,
    }
}

fn config() -> Result<ConfigPg, String> {
    let mut c = crate::servicios::config_pg(
        &|k: &str| std::env::var(k).ok(),
        "FE_PG_MIGRADOR_USUARIO",
        fe_store::bootstrap::ROL_MIGRADOR,
        "FE_PG_MIGRADOR_CLAVE_ARCHIVO",
    )?;
    c.aplicacion = "fe-admin".into();
    c.pool_max = 1;
    Ok(c)
}

/// Punto de entrada de `fe-api admin` (`args` empieza en `admin`). Resultado a
/// stdout y errores a stderr; `2` si la orden está mal escrita.
pub async fn ejecutar(args: impl Iterator<Item = OsString>) -> ExitCode {
    let a = match Admin::try_parse_from(args) {
        Ok(a) => a,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2));
        }
    };
    let quien = std::env::var("FE_OPERADOR").unwrap_or_else(|_| "cli".into());
    let r = async {
        let store = Store::nuevo(config()?.conectar().await.map_err(|e| e.to_string())?);
        correr(&store, a, hoy_colombia(), &quien).await
    };
    match r.await {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hoy_colombia() -> Date {
    time::OffsetDateTime::now_utc()
        .to_offset(fe_domain::OFFSET_COLOMBIA)
        .date()
}
