//! `GET /v1/documentos/{id}`, `/xml`, `/pdf` y `/attached`.
//!
//! La consulta incluye el estado de la entrega al adquirente (`entrega`),
//! incluido `fallida` cuando el evento de correo quedó fallido.
//!
//! Alcance por emisor: un documento de otro emisor responde 404 (no 403,
//! para no revelar que existe). La descarga del XML verifica el SHA-256
//! guardado en la base contra el objeto leído del almacén y deja una fila en
//! `accesos` (Ley 1581). Todo por el pool de lecturas.

use aws_lc_rs::digest;
use axum::Extension;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fe_store::{DocumentoGuardado, Emisor, EstadoDocumento, TipoArtefacto};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::Estado;
use crate::autenticacion::Cliente;
use crate::problema::ErrorApi;
use crate::servicios::Servicios;

#[derive(Serialize)]
struct Totales {
    valor_bruto: String,
    base_imponible: String,
    impuestos: String,
    total: String,
}

#[derive(Serialize)]
struct Consulta {
    id: Uuid,
    clase: &'static str,
    tipo_documento: String,
    numero: String,
    cufe: String,
    estado: &'static str,
    codigo_dian: Option<String>,
    emitido_en: String,
    moneda: String,
    totales: Totales,
    referencia_id: Option<Uuid>,
    /// Factura tipo 03: transcripción rechazada que esta corrige.
    #[serde(skip_serializing_if = "Option::is_none")]
    reemplaza_id: Option<Uuid>,
    /// Factura tipo 03 rechazada: transcripción que la corrigió.
    #[serde(skip_serializing_if = "Option::is_none")]
    reemplazado_por: Option<Uuid>,
    /// Entrega al adquirente: `pendiente`, `enviando`, `enviado`,
    /// `sin_correo` o `fallida` (requiere acción del operador); `null`
    /// mientras la DIAN no acepte el documento.
    entrega: Option<&'static str>,
    /// Estado RADIAN (eventos aceptados o registrados).
    estado_radian: &'static str,
    /// Eventos RADIAN de la factura (recibidos del adquirente y la 034).
    eventos: serde_json::Value,
    creado_en: String,
    actualizado_en: String,
}

fn fecha(t: time::OffsetDateTime) -> String {
    t.to_offset(fe_domain::OFFSET_COLOMBIA)
        .format(&Rfc3339)
        .unwrap_or_default()
}

impl From<DocumentoGuardado> for Consulta {
    fn from(d: DocumentoGuardado) -> Self {
        Self {
            id: d.id,
            clase: d.clase.as_str(),
            tipo_documento: d.tipo_documento,
            numero: d.numero,
            cufe: d.cufe,
            estado: d.estado.as_str(),
            codigo_dian: d.codigo_dian,
            emitido_en: fecha(d.emitido_en),
            moneda: d.moneda,
            totales: Totales {
                valor_bruto: fe_domain::formato_monto(d.valor_bruto),
                base_imponible: fe_domain::formato_monto(d.base_imponible),
                impuestos: fe_domain::formato_monto(d.valor_impuestos),
                total: fe_domain::formato_monto(d.valor_total),
            },
            referencia_id: d.referencia_id,
            reemplaza_id: None,
            reemplazado_por: None,
            entrega: None,
            estado_radian: "sin_eventos",
            eventos: serde_json::Value::Array(Vec::new()),
            creado_en: fecha(d.creado_en),
            actualizado_en: fecha(d.actualizado_en),
        }
    }
}

fn servicios(e: &Estado) -> Result<&Servicios, ErrorApi> {
    e.servicios.as_deref().ok_or(ErrorApi::NoDisponible(
        "servicio sin base de datos configurada",
    ))
}

fn interno(e: fe_store::ErrorStore) -> ErrorApi {
    tracing::error!(error = %e, "error en consulta");
    match &e {
        fe_store::ErrorStore::Bd(x) if crate::emision::es_timeout(x) => {
            ErrorApi::NoDisponible("base de datos no disponible")
        }
        _ => ErrorApi::Interno,
    }
}

async fn emisor_y_documento(
    s: &Servicios,
    c: &Cliente,
    id: Uuid,
) -> Result<(Emisor, DocumentoGuardado), ErrorApi> {
    let emisor = s
        .lecturas
        .emisor_por_nit(&c.nit)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::Prohibido)?;
    let doc = s
        .lecturas
        .documento(emisor.id, id)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::NoEncontrado)?;
    Ok((emisor, doc))
}

/// `GET /v1/documentos/{id}`: estado y totales (sin datos del adquirente).
pub async fn consultar(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let (_, doc) = emisor_y_documento(s, &c, id).await?;
    let entrega = s
        .lecturas
        .estado_entrega_cliente(doc.id)
        .await
        .map_err(interno)?;
    let eventos = s
        .lecturas
        .eventos_de_documento(doc.id)
        .await
        .map_err(interno)?;
    let mut consulta = Consulta::from(doc);
    consulta.entrega = entrega;
    if consulta.tipo_documento == "03" {
        (consulta.reemplaza_id, consulta.reemplazado_por) =
            s.lecturas.cadena_transcripcion(id).await.map_err(interno)?;
    }
    consulta.estado_radian = fe_store::radian::estado_radian(&eventos).as_str();
    consulta.eventos = serde_json::to_value(crate::recepcion::vista_eventos(&eventos))
        .map_err(|_| ErrorApi::Interno)?;
    Ok(axum::Json(consulta).into_response())
}

/// Lee un artefacto y lo verifica contra su SHA-256: de la base si sus
/// bytes siguen ahí (XML firmado aún sin subir al almacén), si no del
/// almacén.
async fn leer_artefacto(
    s: &Servicios,
    emisor: &Emisor,
    doc: &DocumentoGuardado,
    art: &fe_store::Artefacto,
    tipo: TipoArtefacto,
) -> Result<Vec<u8>, ErrorApi> {
    if art.en_base
        && let Some(datos) = s
            .lecturas
            .contenido_artefacto(doc.id, tipo)
            .await
            .map_err(interno)?
    {
        // `None`: el worker lo liberó entre las dos lecturas; ya está en el
        // almacén.
        if digest::digest(&digest::SHA256, &datos).as_ref() != art.sha256.as_slice() {
            tracing::error!(cufe = %doc.cufe, nit_emisor = %emisor.nit, "el artefacto de la base no coincide con su SHA-256");
            return Err(ErrorApi::Interno);
        }
        return Ok(datos);
    }
    let datos = tokio::time::timeout(s.timeout_almacen, s.almacen.leer(&art.llave_objeto))
        .await
        .map_err(|_| ErrorApi::NoDisponible("almacén de documentos"))?
        .map_err(|e| {
            tracing::error!(cufe = %doc.cufe, nit_emisor = %emisor.nit, error = %e, "no se pudo leer un artefacto");
            ErrorApi::NoDisponible("almacén de documentos")
        })?;
    if digest::digest(&digest::SHA256, &datos).as_ref() != art.sha256.as_slice() {
        tracing::error!(cufe = %doc.cufe, nit_emisor = %emisor.nit, "el artefacto del almacén no coincide con su SHA-256");
        return Err(ErrorApi::Interno);
    }
    Ok(datos)
}

fn descarga(datos: Vec<u8>, tipo: &'static str, archivo: &str) -> Response {
    let mut r = (StatusCode::OK, datos).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(tipo));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{archivo}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    r
}

/// `GET /v1/documentos/{id}/xml`: XML firmado, verificado contra su SHA-256.
pub async fn descargar_xml(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let (emisor, doc) = emisor_y_documento(s, &c, id).await?;
    let art = s
        .lecturas
        .artefacto(doc.id, TipoArtefacto::XmlFirmado)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::NoEncontrado)?;
    let xml = leer_artefacto(s, &emisor, &doc, &art, TipoArtefacto::XmlFirmado).await?;
    // Registro de accesos (Ley 1581), fuera de la cadena de auditoría: no
    // serializa las descargas en la cabeza de la cadena.
    s.lecturas
        .registrar_acceso(emisor.id, doc.id, &c.id, "xml")
        .await
        .map_err(interno)?;
    Ok(descarga(
        xml,
        "application/xml; charset=utf-8",
        &format!("{}.xml", doc.numero),
    ))
}

/// Artefacto que genera el worker cuando la DIAN acepta el documento
/// (PDF o `AttachedDocument`). Si todavía no existe:
///
/// - documento rechazado: 409 `documento_rechazado` (nunca existirá);
/// - en cualquier otro estado: 409 `representacion_pendiente` con el
///   estado en el detalle (el cliente reintenta más tarde).
///
/// Mismo alcance por emisor y mismo registro en `accesos` que el XML.
async fn descargar_generado(
    e: &Estado,
    c: &Cliente,
    id: Uuid,
    tipo: TipoArtefacto,
    recurso: &'static str,
    contenido: &'static str,
    extension: &str,
) -> Result<Response, ErrorApi> {
    let s = servicios(e)?;
    let (emisor, doc) = emisor_y_documento(s, c, id).await?;
    let art = s.lecturas.artefacto(doc.id, tipo).await.map_err(interno)?;
    let Some(art) = art else {
        return Err(match doc.estado {
            EstadoDocumento::Rechazado => ErrorApi::Conflicto(
                "documento_rechazado",
                "la DIAN rechazó el documento: no tiene representación gráfica".into(),
            ),
            otro => ErrorApi::Conflicto(
                "representacion_pendiente",
                format!(
                    "el documento está en estado {}; se genera cuando la DIAN lo acepta, reintente más tarde",
                    otro.as_str()
                ),
            ),
        });
    };
    let datos = leer_artefacto(s, &emisor, &doc, &art, tipo).await?;
    s.lecturas
        .registrar_acceso(emisor.id, doc.id, &c.id, recurso)
        .await
        .map_err(interno)?;
    Ok(descarga(
        datos,
        contenido,
        &format!("{}.{extension}", doc.numero),
    ))
}

/// `GET /v1/documentos/{id}/pdf`: representación gráfica (con el QR) que
/// genera el worker tras la aceptación de la DIAN.
pub async fn descargar_pdf(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
) -> Result<Response, ErrorApi> {
    descargar_generado(
        &e,
        &c,
        id,
        TipoArtefacto::Pdf,
        "pdf",
        "application/pdf",
        "pdf",
    )
    .await
}

/// `GET /v1/documentos/{id}/attached`: `AttachedDocument` firmado (la
/// factura y el `ApplicationResponse` de la DIAN).
pub async fn descargar_attached(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
) -> Result<Response, ErrorApi> {
    descargar_generado(
        &e,
        &c,
        id,
        TipoArtefacto::AttachedDocument,
        "attached_document",
        "application/xml; charset=utf-8",
        "attached.xml",
    )
    .await
}
