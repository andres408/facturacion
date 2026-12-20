//! Errores HTTP uniformes en formato RFC 9457 (antes RFC 7807,
//! `application/problem+json`).
//!
//! - Los handlers devuelven [`ErrorApi`]; su respuesta solo lleva el
//!   estado y el [`Problema`] como extensión.
//! - El middleware [`uniformar`] escribe el cuerpo JSON con el id de la
//!   petición, y convierte en problema **cualquier** otra respuesta de error
//!   (rechazos de extractores de axum, 404/405, 413 del límite de cuerpo, 503
//!   del timeout).
//! - Nunca se envían detalles internos (SQL, rutas, trazas, errores de red):
//!   solo un título fijo, un código estable y, en errores de validación, el
//!   mensaje del dominio (que no lleva datos personales ni secretos).

use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::observabilidad::IdPeticion;

/// Tipo de contenido de un problema.
pub const PROBLEMA_JSON: &str = "application/problem+json";

/// Cuerpo de un problema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problema {
    /// URI del tipo (`urn:fe:problema:<codigo>`).
    #[serde(rename = "type")]
    pub tipo: String,
    /// Título fijo.
    pub title: &'static str,
    /// Estado HTTP.
    pub status: u16,
    /// Detalle (solo validación; nunca internos).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Código estable para el cliente.
    pub codigo: &'static str,
    /// Id de la petición (también en `x-request-id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl Problema {
    /// Problema sin detalle.
    #[must_use]
    pub fn nuevo(estado: StatusCode, codigo: &'static str, titulo: &'static str) -> Self {
        Self {
            tipo: format!("urn:fe:problema:{codigo}"),
            title: titulo,
            status: estado.as_u16(),
            detail: None,
            codigo,
            request_id: None,
        }
    }

    /// Problema genérico para un estado.
    #[must_use]
    pub fn por_estado(estado: StatusCode) -> Self {
        let (codigo, titulo) = match estado {
            StatusCode::BAD_REQUEST => ("peticion_invalida", "Petición inválida"),
            StatusCode::UNAUTHORIZED => ("no_autenticado", "Autenticación requerida"),
            StatusCode::FORBIDDEN => ("prohibido", "Acceso denegado"),
            StatusCode::NOT_FOUND => ("no_encontrado", "Recurso no encontrado"),
            StatusCode::METHOD_NOT_ALLOWED => ("metodo_no_permitido", "Método no permitido"),
            StatusCode::NOT_ACCEPTABLE => ("no_aceptable", "Formato no aceptable"),
            StatusCode::CONFLICT => ("conflicto", "Conflicto"),
            StatusCode::PAYLOAD_TOO_LARGE => ("cuerpo_demasiado_grande", "Cuerpo demasiado grande"),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                ("tipo_no_soportado", "Tipo de contenido no soportado")
            }
            StatusCode::UNPROCESSABLE_ENTITY => ("no_procesable", "Contenido no procesable"),
            StatusCode::TOO_MANY_REQUESTS => ("demasiadas_peticiones", "Demasiadas peticiones"),
            StatusCode::NOT_IMPLEMENTED => ("no_implementado", "No implementado"),
            StatusCode::SERVICE_UNAVAILABLE => ("no_disponible", "Servicio no disponible"),
            s if s.is_client_error() => ("peticion_invalida", "Petición inválida"),
            _ => ("error_interno", "Error interno"),
        };
        Self::nuevo(estado, codigo, titulo)
    }

    fn con_detalle(mut self, d: impl Into<String>) -> Self {
        let mut d: String = d.into();
        // Acotado: nunca arrastrar entradas grandes.
        if d.len() > 300 {
            let mut corte = 300;
            while !d.is_char_boundary(corte) {
                corte = corte.saturating_sub(1);
            }
            d.truncate(corte);
        }
        self.detail = Some(d);
        self
    }
}

/// Error de un handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorApi {
    /// Falta o no vale la credencial.
    NoAutenticado,
    /// El cliente no tiene alcance sobre el emisor.
    Prohibido,
    /// No existe (o es de otro emisor).
    NoEncontrado,
    /// Falta `Idempotency-Key`.
    FaltaLlaveIdempotencia,
    /// `Idempotency-Key` con formato inválido.
    LlaveIdempotenciaInvalida,
    /// JSON mal formado (sintaxis).
    JsonInvalido(String),
    /// Contenido que no cumple las reglas (dominio, catálogos, UBL).
    Validacion(String),
    /// Misma `Idempotency-Key` con otra petición.
    ConflictoIdempotencia,
    /// Conflicto con el estado de un recurso.
    Conflicto(&'static str, String),
    /// Límite de tasa; segundos para reintentar.
    DemasiadasPeticiones(u64),
    /// Funcionalidad pendiente.
    NoImplementado(&'static str),
    /// Dependencia no disponible (firma, almacén, base, secretos).
    NoDisponible(&'static str),
    /// Error interno (el detalle va solo al log, por código).
    Interno,
}

impl ErrorApi {
    /// Problema correspondiente.
    #[must_use]
    pub fn problema(&self) -> Problema {
        use StatusCode as S;
        match self {
            Self::NoAutenticado => Problema::por_estado(S::UNAUTHORIZED),
            Self::Prohibido => Problema::por_estado(S::FORBIDDEN),
            Self::NoEncontrado => Problema::por_estado(S::NOT_FOUND),
            Self::FaltaLlaveIdempotencia => Problema::nuevo(
                S::BAD_REQUEST,
                "falta_idempotency_key",
                "Falta la cabecera Idempotency-Key",
            ),
            Self::LlaveIdempotenciaInvalida => Problema::nuevo(
                S::BAD_REQUEST,
                "idempotency_key_invalida",
                "Idempotency-Key inválida",
            )
            .con_detalle("1 a 255 caracteres ASCII visibles"),
            Self::JsonInvalido(d) => {
                Problema::nuevo(S::BAD_REQUEST, "json_invalido", "JSON inválido").con_detalle(d)
            }
            Self::Validacion(d) => Problema::nuevo(
                S::UNPROCESSABLE_ENTITY,
                "validacion",
                "El documento no cumple las reglas",
            )
            .con_detalle(d),
            Self::ConflictoIdempotencia => Problema::nuevo(
                S::UNPROCESSABLE_ENTITY,
                "idempotency_key_reutilizada",
                "La Idempotency-Key ya se usó con otra petición",
            ),
            Self::Conflicto(codigo, d) => {
                Problema::nuevo(S::CONFLICT, codigo, "Conflicto").con_detalle(d.clone())
            }
            Self::DemasiadasPeticiones(_) => Problema::por_estado(S::TOO_MANY_REQUESTS),
            Self::NoImplementado(d) => Problema::por_estado(S::NOT_IMPLEMENTED).con_detalle(*d),
            Self::NoDisponible(d) => Problema::por_estado(S::SERVICE_UNAVAILABLE).con_detalle(*d),
            Self::Interno => Problema::por_estado(S::INTERNAL_SERVER_ERROR),
        }
    }
}

impl IntoResponse for ErrorApi {
    fn into_response(self) -> Response {
        let p = self.problema();
        let estado = StatusCode::from_u16(p.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut r = estado.into_response();
        match self {
            Self::NoAutenticado => {
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"fe-api\""),
                );
            }
            Self::DemasiadasPeticiones(s) => {
                if let Ok(v) = HeaderValue::from_str(&s.max(1).to_string()) {
                    r.headers_mut().insert(header::RETRY_AFTER, v);
                }
            }
            _ => {}
        }
        r.extensions_mut().insert(p);
        r
    }
}

fn es_problema(r: &Response) -> bool {
    r.headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(PROBLEMA_JSON.as_bytes()))
}

/// Middleware: toda respuesta 4xx/5xx sale como `application/problem+json`
/// con el id de la petición.
pub async fn uniformar(req: Request, next: Next) -> Response {
    let id = req
        .extensions()
        .get::<IdPeticion>()
        .map(|i| i.0.to_string());
    let r = next.run(req).await;
    let estado = r.status();
    if !(estado.is_client_error() || estado.is_server_error()) || es_problema(&r) {
        return r;
    }
    let (mut partes, _cuerpo) = r.into_parts();
    let mut p = partes
        .extensions
        .remove::<Problema>()
        .unwrap_or_else(|| Problema::por_estado(estado));
    p.request_id = id;
    let cuerpo = serde_json::to_vec(&p).unwrap_or_default();
    partes.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEMA_JSON),
    );
    partes.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(partes, axum::body::Body::from(cuerpo))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detalle_acotado_en_limite_de_caracter() {
        let p = Problema::por_estado(StatusCode::BAD_REQUEST).con_detalle("ñ".repeat(400));
        assert!(p.detail.is_some_and(|d| d.len() <= 300));
    }

    #[test]
    fn interno_sin_detalle() {
        let p = ErrorApi::Interno.problema();
        assert_eq!(p.status, 500);
        assert!(p.detail.is_none());
        assert_eq!(p.codigo, "error_interno");
    }
}
