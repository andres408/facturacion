//! Modo contingencia tipo 03 (Fase 6B): endpoints administrativos.
//!
//! | Ruta | Uso |
//! | --- | --- |
//! | `GET /v1/contingencia` | estado del emisor: periodo abierto o último, y documentos retenidos / en plazo / por vencer / vencidos |
//! | `POST /v1/contingencia` | activar: `{"motivo": "<código>"}` (p. ej. `erp-caido`, `sin-conexion`); exige un rango de contingencia vigente (409 `sin_rango_contingencia`) |
//! | `POST /v1/contingencia/restablecer` | el inconveniente se superó: empieza el plazo de 48 h y el worker transmite lo retenido |
//!
//! Los `POST` exigen el permiso `contingencia` del cliente
//! ([`crate::autenticacion`]) e `Idempotency-Key` (misma semántica que la
//! emisión: la misma llave devuelve la misma respuesta), y quedan en la
//! auditoría encadenada del emisor (`contingencia.activada` /
//! `contingencia.restablecida`, con el cliente). El motivo es un **código**
//! (`[a-z0-9_.-]`, 1-64), no texto libre: no debe traer datos personales.
//!
//! # Norma (resumen; detalle en `fe_store::contingencia`)
//!
//! - Res. DIAN 000227 de 2025, art. 1.5.1.5.7.1 num. 1.1: es para
//!   **inconvenientes tecnológicos del facturador**. Mientras dura se expide
//!   factura de talonario o de papel (aquí la genera el sistema con la
//!   numeración de contingencia y se entrega como representación gráfica);
//!   superado, se transcribe como "factura tipo 3" con CUDE y se transmite
//!   dentro de las 48 horas siguientes (num. 1.1.2). Además hay que avisar
//!   a la DIAN con carta del representante legal a
//!   `contingencia.facturadorvp@dian.gov.co` al declararla y al superarla
//!   (anexo 1.9 §12.1, pág. 679): **eso no lo hace el sistema**.
//! - Si la que falla es la **DIAN** (num. 1.3; anexo §12.2-12.4, pág.
//!   680-682) no se usa este modo: se sigue facturando electrónicamente y
//!   el worker transmite cuando el servicio vuelve (outbox, reintentos,
//!   circuit breaker). Por eso la activación automática por circuit breaker
//!   del worker está **apagada** por defecto: solo tiene sentido si la
//!   causa probable es la conectividad del propio facturador.
//! - Notas crédito/débito y eventos no tienen esquema de contingencia
//!   (pág. 679): se generan al superarse el inconveniente. En un periodo
//!   abierto las notas responden 409 (`nota_en_contingencia`), los eventos
//!   RADIAN 409 (`evento_en_contingencia`) y el worker no emite
//!   aceptaciones tácitas.
//! - `FE_CONTINGENCIA_NITS` (configuración) fuerza el modo para esos
//!   emisores: la primera factura abre el periodo (origen
//!   `configuracion`) y el restablecimiento responde 409 mientras el NIT
//!   siga en la variable.

use axum::Extension;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fe_store::contingencia::{
    OrigenContingencia, PeriodoContingencia, ResumenContingencia, motivo_valido,
};
use fe_store::{EstadoIdempotencia, InicioEmision};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Estado;
use crate::autenticacion::Cliente;
use crate::emision::{json, llave_idempotencia, respuesta_repetida, servicios, sha256};
use crate::problema::ErrorApi;
use crate::servicios::Servicios;

/// Margen antes del límite legal a partir del cual un documento cuenta
/// como "por vencer" en el estado.
pub const AVISO_POR_VENCER: std::time::Duration = std::time::Duration::from_secs(12 * 3600);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Activar {
    motivo: String,
}

#[derive(Debug, Serialize)]
struct PeriodoJson {
    id: uuid::Uuid,
    origen: &'static str,
    motivo: String,
    iniciado_en: String,
    restablecido_en: Option<String>,
    plazo_hasta: Option<String>,
}

#[derive(Debug, Serialize)]
struct DocumentosJson {
    retenidos: i64,
    en_plazo: i64,
    por_vencer: i64,
    vencidos: i64,
    rechazados: i64,
    proximo_limite: Option<String>,
}

#[derive(Debug, Serialize)]
struct EstadoJson {
    activa: bool,
    forzada_por_configuracion: bool,
    periodo: Option<PeriodoJson>,
    documentos: DocumentosJson,
}

fn fecha(t: OffsetDateTime) -> Result<String, ErrorApi> {
    t.format(&Rfc3339).map_err(|_| ErrorApi::Interno)
}

fn periodo_json(p: &PeriodoContingencia) -> Result<PeriodoJson, ErrorApi> {
    Ok(PeriodoJson {
        id: p.id,
        origen: p.origen.as_str(),
        motivo: p.motivo.clone(),
        iniciado_en: fecha(p.iniciado_en)?,
        restablecido_en: p.restablecido_en.map(fecha).transpose()?,
        plazo_hasta: p.plazo_hasta().map(fecha).transpose()?,
    })
}

fn estado_json(
    periodo: Option<&PeriodoContingencia>,
    r: &ResumenContingencia,
    forzada: bool,
) -> Result<EstadoJson, ErrorApi> {
    Ok(EstadoJson {
        activa: periodo.is_some_and(PeriodoContingencia::abierto),
        forzada_por_configuracion: forzada,
        periodo: periodo.map(periodo_json).transpose()?,
        documentos: DocumentosJson {
            retenidos: r.retenidos,
            en_plazo: r.en_plazo,
            por_vencer: r.por_vencer,
            vencidos: r.vencidos,
            rechazados: r.rechazados,
            proximo_limite: r.proximo_limite.map(fecha).transpose()?,
        },
    })
}

fn error_bd(e: fe_store::ErrorStore) -> ErrorApi {
    if matches!(e, fe_store::ErrorStore::SinRangoVigente(_)) {
        return ErrorApi::Conflicto(
            "sin_rango_contingencia",
            "el emisor no tiene un rango de numeración de contingencia vigente y con números \
             libres: sin él no podría facturar durante la contingencia"
                .into(),
        );
    }
    tracing::error!(error = %e, sqlstate = ?e.sqlstate(), "error de persistencia (contingencia)");
    if let fe_store::ErrorStore::Bd(x) = &e
        && crate::emision::es_timeout(x)
    {
        return ErrorApi::NoDisponible(
            "base de datos ocupada; reintente con la misma Idempotency-Key",
        );
    }
    ErrorApi::Interno
}

fn json_ok(estado: StatusCode, cuerpo: Vec<u8>) -> Response {
    let mut resp = (estado, cuerpo).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

async fn emisor(s: &Servicios, c: &Cliente) -> Result<fe_store::Emisor, ErrorApi> {
    s.lecturas
        .emisor_por_nit(&c.nit)
        .await
        .map_err(error_bd)?
        .ok_or(ErrorApi::Prohibido)
}

/// Estado actual (también para el cuerpo de las respuestas de los `POST`).
async fn estado_actual(s: &Servicios, em: &fe_store::Emisor) -> Result<EstadoJson, ErrorApi> {
    let periodo = match s.lecturas.periodo_abierto(em.id).await.map_err(error_bd)? {
        Some(p) => Some(p),
        None => s.lecturas.ultimo_periodo(em.id).await.map_err(error_bd)?,
    };
    let r = s
        .lecturas
        .resumen_contingencia(Some(em.id), AVISO_POR_VENCER)
        .await
        .map_err(error_bd)?;
    estado_json(
        periodo.as_ref(),
        &r,
        s.contingencia_forzada.contains(&em.nit),
    )
}

/// `GET /v1/contingencia`.
///
/// # Errors
/// [`ErrorApi`].
pub async fn consultar(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let em = emisor(s, &c).await?;
    let cuerpo =
        serde_json::to_vec(&estado_actual(s, &em).await?).map_err(|_| ErrorApi::Interno)?;
    Ok(json_ok(StatusCode::OK, cuerpo))
}

#[derive(Clone, Copy)]
enum Accion {
    Activar,
    Restablecer,
}

async fn administrar(
    e: &Estado,
    c: &Cliente,
    h: &HeaderMap,
    cuerpo: &[u8],
    accion: Accion,
) -> Result<Response, ErrorApi> {
    let s = servicios(e)?;
    if !c.contingencia {
        return Err(ErrorApi::Prohibido);
    }
    let llave = llave_idempotencia(h)?;
    let ruta = match accion {
        Accion::Activar => "/v1/contingencia",
        Accion::Restablecer => "/v1/contingencia/restablecer",
    };
    let hash = sha256(&[b"POST ", ruta.as_bytes(), b"\n", cuerpo]);
    let motivo = match accion {
        Accion::Activar => {
            let a: Activar = json(cuerpo)?;
            if !motivo_valido(&a.motivo) {
                return Err(ErrorApi::Validacion(
                    "motivo: código de 1 a 64 caracteres [a-z0-9_.-] (sin texto libre)".into(),
                ));
            }
            Some(a.motivo)
        }
        Accion::Restablecer => None,
    };
    let em = emisor(s, c).await?;
    match s
        .lecturas
        .consultar_idempotencia(em.id, &llave, &hash)
        .await
        .map_err(error_bd)?
    {
        EstadoIdempotencia::Repetida(r) => return Ok(respuesta_repetida(r)),
        EstadoIdempotencia::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
        EstadoIdempotencia::Libre => {}
    }
    if matches!(accion, Accion::Restablecer) && s.contingencia_forzada.contains(&em.nit) {
        return Err(ErrorApi::Conflicto(
            "contingencia_por_configuracion",
            "el emisor está en FE_CONTINGENCIA_NITS: quite el NIT de la configuración y \
             reinicie fe-api antes de restablecer"
                .into(),
        ));
    }
    let mut tx = match s
        .store
        .iniciar_emision(em.id, &llave, &hash, s.vigencia_idempotencia)
        .await
        .map_err(error_bd)?
    {
        InicioEmision::Nueva(t) => t,
        InicioEmision::Repetida(r) => return Ok(respuesta_repetida(r)),
        InicioEmision::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
    };
    let (estado_http, accion_txt) = match accion {
        Accion::Activar => {
            let motivo = motivo.unwrap_or_default();
            let (p, nuevo) = tx
                .activar_contingencia(OrigenContingencia::Manual, &motivo, &c.id)
                .await
                .map_err(error_bd)?;
            if nuevo {
                tracing::warn!(nit_emisor = %em.nit, estado = "contingencia_activada", codigo = %p.motivo, "modo contingencia tipo 03 activado");
                (StatusCode::CREATED, "activada")
            } else {
                (StatusCode::OK, "ya_activa")
            }
        }
        Accion::Restablecer => match tx.restablecer_contingencia(&c.id).await.map_err(error_bd)? {
            Some(p) => {
                tracing::warn!(nit_emisor = %em.nit, estado = "contingencia_restablecida", plazo_horas = p.plazo_horas, "contingencia restablecida: corre el plazo de transmisión");
                (StatusCode::OK, "restablecida")
            }
            None => {
                return Err(ErrorApi::Conflicto(
                    "contingencia_inactiva",
                    "el emisor no tiene un periodo de contingencia abierto".into(),
                ));
            }
        },
    };
    // El cuerpo se arma después del cambio, con la misma transacción
    // todavía abierta: se lee el periodo por el pool de lecturas, así que
    // se describe a partir de lo que devolvió la escritura.
    #[derive(Serialize)]
    struct Respuesta<'a> {
        resultado: &'a str,
    }
    let cuerpo_resp = serde_json::to_vec(&Respuesta {
        resultado: accion_txt,
    })
    .map_err(|_| ErrorApi::Interno)?;
    tx.guardar_respuesta(estado_http.as_u16(), &cuerpo_resp, None)
        .await
        .map_err(error_bd)?;
    tx.confirmar().await.map_err(error_bd)?;
    Ok(json_ok(estado_http, cuerpo_resp))
}

/// `POST /v1/contingencia`.
///
/// # Errors
/// [`ErrorApi`].
pub async fn activar(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    administrar(&e, &c, &h, &cuerpo, Accion::Activar).await
}

/// `POST /v1/contingencia/restablecer`.
///
/// # Errors
/// [`ErrorApi`].
pub async fn restablecer(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    administrar(&e, &c, &h, &cuerpo, Accion::Restablecer).await
}
