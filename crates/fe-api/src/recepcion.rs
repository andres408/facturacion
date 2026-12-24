//! Buzón de recepción y eventos RADIAN (Fase 6A).
//!
//! | Ruta | Uso |
//! | --- | --- |
//! | `POST /v1/recepcion` | recibir un `AttachedDocument` (XML o ZIP de §9.2) de un proveedor |
//! | `GET /v1/recepcion/{id}` | estado del documento recibido y sus eventos |
//! | `POST /v1/recepcion/{id}/eventos` | emitir `030`, `031`, `032` o `033` (JSON) |
//! | `POST /v1/documentos/{id}/eventos-recibidos` | registrar un evento que el adquirente generó sobre una factura propia (XML) |
//!
//! Todos los `POST` exigen `Idempotency-Key` (misma semántica que la
//! emisión: misma llave y cuerpo → misma respuesta).
//!
//! # Defensas del buzón
//!
//! - Tamaño: el límite de cuerpo de la API y, además, [`MAX_RECEPCION`].
//! - ZIP: [`fe_dian::zip::desempaquetar`] con límites (entradas, bytes por
//!   entrada y totales leídos con tope: contra ZIP bomb) y nombres sin
//!   rutas (`/`, `\`, `..`: contra path traversal). Solo un `.xml`; un
//!   `.pdf` se ignora.
//! - XML: lector sin DTD ni entidades (XXE), con [`fe_ubl::leer::Limites`].
//! - Firma XAdES de la factura y del contenedor con las anclas configuradas
//!   (`FE_RECEPCION_*`), estructura y CUFE consistentes
//!   ([`fe_ubl::recepcion`]); el adquirente debe ser el emisor del cliente
//!   autenticado y el ambiente, el del emisor. El CUFE no se puede
//!   recalcular (exige la clave técnica del proveedor): el worker lo
//!   confirma con `GetStatus` y compara la factura con la copia de la DIAN
//!   (`GetXmlByDocumentKey`); solo entonces (`validado`) se pueden emitir
//!   eventos.
//! - Firmante: el certificado que firma la factura debe ser del proveedor
//!   (y el de un evento recibido, del adquirente). El perfil de las ECD
//!   colombianas no tiene un campo único para el NIT: se compara con
//!   [`fe_crypto::Certificado::identificaciones`] (atributo
//!   `1.3.6.1.4.1.23267.2.3` de NIT con DV y `serialNumber` 2.5.4.5). La
//!   firma del `AttachedDocument` no se ata a un NIT: la puede hacer el
//!   proveedor tecnológico del emisor.
//! - Fechas de las firmas de **facturas** recibidas: la vigencia de la
//!   cadena se evalúa en el `SigningTime` (una factura firmada con un
//!   certificado vigente sigue siendo válida aunque el certificado venza
//!   después) y la revocación con la CRL vigente hoy, contando solo las
//!   revocaciones anteriores o iguales al `SigningTime`
//!   ([`OpcionesVerificacion::recibido`]). Un `SigningTime` futuro se
//!   rechaza (DC24). El `SigningTime` lo declara el firmante (XAdES-EPES,
//!   sin sello de tiempo de un tercero): lo acota la confirmación de la
//!   DIAN (`GetStatus` + `GetXmlByDocumentKey`), que ya validó la firma al
//!   recibirla. Evaluar la cadena en la fecha de validación de la DIAN no
//!   es posible hoy: la respuesta de `GetStatus` (`DianResponse`, §7.11.3,
//!   pág. 339-341) no trae `ValidationDate`; esa fecha solo está en el
//!   `IssueDate`/`IssueTime` del `ApplicationResponse` y en
//!   `ResultOfVerification/ValidationDate` del contenedor (AE54-AE55,
//!   pág. 266), que trae el proveedor sin firma de la DIAN que podamos
//!   verificar aquí (pendiente: verificar el AR firmado por la DIAN en
//!   habilitación y usar su fecha).
//! - **Eventos** recibidos: cadena y CRL en el instante de la recepción
//!   ([`OpcionesVerificacion::en`]): un evento no se puede antedatar con
//!   un certificado ya vencido o revocado (llegan al registrarse; no hay
//!   confirmación de la DIAN que acote un `SigningTime` atrasado).
//! - Con anclas sin CRL (`FE_RECEPCION_SIN_CRL=1`, solo desarrollo) un
//!   emisor en producción (ambiente `1`) recibe 503.
//!
//! Logs: CUFE, NIT del emisor, estado y código; nunca el XML ni la razón
//! social del proveedor (va cifrada en la base).

use std::sync::Arc;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fe_crypto::xades::{OpcionesFirma, OpcionesVerificacion, verificar_firma_con};
use fe_crypto::{AnclaConfianza, Certificado, PinSoftware, Signer};
use fe_domain::catalogos::{TipoDocumentoIdentidad, TipoOrganizacion};
use fe_domain::radian::{ConceptoReclamo, TipoEvento, validar_evento};
use fe_domain::{FechaHora, Identificacion, Tercero, calcular_dv};
use fe_store::auditoria::EventoAuditoria;
use fe_store::radian::{
    Direccion, DocumentoRecibido, EstadoRecibido, EventoRadian, NuevoDocumentoRecibido,
    NuevoEventoRadian, Objetivo, cifrar_razon_social, estado_radian, historial,
    razon_social_proveedor,
};
use fe_store::{
    ClaseDocumento, Emisor, ErrorStore, EstadoDocumento, EstadoIdempotencia, InicioEmision,
};
use fe_ubl::evento::{
    DatosEvento, ParteEvento, PersonaEvento, ReferenciaEvento, generar_evento, leer_evento,
    verificar_cude_evento,
};
use fe_ubl::recepcion::{ErrorRecepcion, FacturaRecibida, MAX_ATTACHED, analizar_attached};
use rust_decimal::Decimal;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::Estado;
use crate::autenticacion::Cliente;
use crate::emision::{ahora, hex, json, llave_idempotencia, respuesta_repetida, servicios, sha256};
use crate::problema::ErrorApi;
use crate::servicios::Servicios;

/// Tamaño máximo del cuerpo de `POST /v1/recepcion` (además del límite
/// general de la API, `FE_API_BODY_LIMIT_BYTES`).
pub const MAX_RECEPCION: usize = MAX_ATTACHED;
/// Tamaño máximo de un evento recibido.
pub const MAX_EVENTO_RECIBIDO: usize = fe_ubl::evento::MAX_EVENTO;

fn fecha(t: OffsetDateTime) -> String {
    t.to_offset(fe_domain::OFFSET_COLOMBIA)
        .format(&Rfc3339)
        .unwrap_or_default()
}

fn interno(e: ErrorStore) -> ErrorApi {
    match &e {
        ErrorStore::Bd(x) if crate::emision::es_timeout(x) => {
            ErrorApi::NoDisponible("base de datos ocupada; reintente con la misma Idempotency-Key")
        }
        _ => {
            tracing::error!(error = %e, sqlstate = ?e.sqlstate(), "error de persistencia");
            ErrorApi::Interno
        }
    }
}

async fn emisor(s: &Servicios, c: &Cliente) -> Result<Emisor, ErrorApi> {
    s.lecturas
        .emisor_por_nit(&c.nit)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::Prohibido)
}

async fn idempotencia_previa(
    s: &Servicios,
    emisor_id: Uuid,
    llave: &str,
    hash: &[u8; 32],
) -> Result<Option<Response>, ErrorApi> {
    match s
        .lecturas
        .consultar_idempotencia(emisor_id, llave, hash)
        .await
        .map_err(interno)?
    {
        EstadoIdempotencia::Repetida(r) => Ok(Some(respuesta_repetida(r))),
        EstadoIdempotencia::Conflicto => Err(ErrorApi::ConflictoIdempotencia),
        EstadoIdempotencia::Libre => Ok(None),
    }
}

async fn guardar(
    s: &Servicios,
    llave: &str,
    datos: Vec<u8>,
    cufe: &str,
    nit: &str,
) -> Result<(), ErrorApi> {
    match tokio::time::timeout(
        s.timeout_almacen,
        s.almacen.guardar(llave, datos, "application/xml"),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            tracing::error!(cufe, nit_emisor = nit, error = %e, "no se pudo guardar en el almacén; se revierte");
            Err(ErrorApi::NoDisponible("almacén de documentos"))
        }
        Err(_) => {
            tracing::error!(cufe, nit_emisor = nit, "timeout del almacén; se revierte");
            Err(ErrorApi::NoDisponible("almacén de documentos"))
        }
    }
}

fn creado(cuerpo: Vec<u8>, ubicacion: &str) -> Response {
    let mut r = (StatusCode::CREATED, cuerpo).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(ubicacion) {
        h.insert(header::LOCATION, v);
    }
    r
}

fn carpeta(nit: &str, t: OffsetDateTime, tipo: &str, id: Uuid) -> String {
    format!(
        "{nit}/{tipo}/{:04}/{:02}/{id}",
        t.year(),
        u8::from(t.month())
    )
}

// ---------------------------------------------------------------------------
// POST /v1/recepcion
// ---------------------------------------------------------------------------

/// Anclas del buzón para el emisor: 503 si no hay, o si el emisor está en
/// producción y las anclas no exigen CRL.
async fn anclas(s: &Servicios, emisor: &Emisor) -> Result<Arc<AnclaConfianza>, ErrorApi> {
    let a = s
        .anclas_recepcion
        .as_ref()
        .ok_or(ErrorApi::NoDisponible(
            "buzón sin anclas de confianza configuradas",
        ))?
        .actual()
        .await;
    if !crl_admitida(emisor.ambiente, &a) {
        tracing::error!(nit_emisor = %emisor.nit, codigo = "buzon_sin_crl", "buzón sin CRL para un emisor en producción");
        return Err(ErrorApi::NoDisponible(
            "buzón sin CRL configurada: no se admite en producción",
        ));
    }
    Ok(a)
}

/// Anclas sin CRL (`FE_RECEPCION_SIN_CRL=1`) solo en pruebas (ambiente 2).
fn crl_admitida(ambiente: i16, a: &AnclaConfianza) -> bool {
    ambiente != 1 || a.exige_crl()
}

/// `true` si el certificado identifica a `documento` (sin DV). Si el
/// certificado no trae identificación en los atributos conocidos lo dice
/// el log (sin datos del titular).
fn firmado_por(c: &Certificado, documento: &str) -> bool {
    let ids = c.identificaciones();
    if ids.is_empty() {
        tracing::warn!(
            codigo = "certificado_sin_identificacion",
            "certificado sin identificación reconocida (ni 1.3.6.1.4.1.23267.2.3 ni serialNumber)"
        );
        return false;
    }
    ids.iter().any(|x| x == documento)
}

/// `cbc:ID` de un evento o factura de un tercero (AAD05: 1-50).
fn numero_valido(n: &str) -> bool {
    (1..=50).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Motivos de rechazo del buzón (al cliente; sin datos del documento).
fn rechazo(e: &ErrorRecepcion) -> ErrorApi {
    ErrorApi::Validacion(format!("documento recibido inválido: {e}"))
}

/// Extrae el `AttachedDocument` del cuerpo: XML tal cual o ZIP (§9.2) con
/// un solo `.xml` (y opcionalmente el `.pdf`).
fn extraer(cuerpo: &[u8]) -> Result<Vec<u8>, ErrorApi> {
    if cuerpo.len() > MAX_RECEPCION {
        return Err(ErrorApi::Validacion("documento demasiado grande".into()));
    }
    if !cuerpo.starts_with(b"PK\x03\x04") {
        return Ok(cuerpo.to_vec());
    }
    let l = fe_dian::zip::LimitesZip {
        max_entradas: 2,
        max_bytes_entrada: MAX_ATTACHED,
        max_bytes_total: MAX_ATTACHED.saturating_mul(2),
        max_bytes_zip: MAX_RECEPCION,
    };
    let entradas = fe_dian::zip::desempaquetar(cuerpo, &l)
        .map_err(|e| ErrorApi::Validacion(format!("ZIP inválido o fuera de los límites: {e}")))?;
    let mut xml = entradas
        .into_iter()
        .filter(|(n, _)| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("xml"))
        })
        .map(|(_, d)| d);
    match (xml.next(), xml.next()) {
        (Some(x), None) => Ok(x),
        _ => Err(ErrorApi::Validacion(
            "el ZIP debe traer exactamente un AttachedDocument (.xml)".into(),
        )),
    }
}

/// Verificación bloqueante: estructura y campos, firma del contenedor y de
/// la factura (en su `SigningTime`, ver el módulo) y firmante = proveedor.
fn verificar_recibido(
    cuerpo: &[u8],
    anclas: &AnclaConfianza,
) -> Result<(Vec<u8>, FacturaRecibida, Decimal), ErrorApi> {
    let ad = extraer(cuerpo)?;
    let f = analizar_attached(&ad).map_err(|e| rechazo(&e))?;
    let valor_total = f.validar_campos().map_err(|e| rechazo(&e))?;
    let ahora = OffsetDateTime::now_utc();
    let v = verificar_firma_con(
        &f.xml_factura,
        anclas,
        &OpcionesVerificacion::recibido(ahora),
    )
    .map_err(|e| ErrorApi::Validacion(format!("firma de la factura inválida: {e}")))?;
    if !firmado_por(&v.firmante, &f.nit_proveedor) {
        tracing::warn!(cufe = %f.cufe, codigo = "firmante_ajeno", "factura recibida firmada con un certificado que no es del proveedor");
        return Err(ErrorApi::Validacion(
            "el certificado que firma la factura no es del proveedor (AccountingSupplierParty)"
                .into(),
        ));
    }
    let sin_fecha = OpcionesVerificacion {
        fecha_emision: false,
        ..OpcionesVerificacion::recibido(ahora)
    };
    verificar_firma_con(&ad, anclas, &sin_fecha)
        .map_err(|e| ErrorApi::Validacion(format!("firma del AttachedDocument inválida: {e}")))?;
    Ok((ad, f, valor_total))
}

#[derive(Serialize)]
struct Recibido<'a> {
    id: Uuid,
    cufe: &'a str,
    numero: &'a str,
    tipo_documento: &'a str,
    nit_proveedor: &'a str,
    emitida_en: String,
    forma_pago: Option<&'a str>,
    moneda: &'a str,
    valor_total: String,
    estado: &'static str,
    codigo_dian: Option<&'a str>,
    estado_radian: &'static str,
    recibido_en: String,
    eventos: Vec<EventoVista<'a>>,
}

#[derive(Serialize)]
pub(crate) struct EventoVista<'a> {
    id: Uuid,
    tipo: &'static str,
    direccion: &'static str,
    numero: &'a str,
    cude: &'a str,
    estado: &'static str,
    codigo_dian: Option<&'a str>,
    emitido_en: String,
}

pub(crate) fn vista_eventos(ev: &[EventoRadian]) -> Vec<EventoVista<'_>> {
    ev.iter()
        .map(|e| EventoVista {
            id: e.id,
            tipo: e.tipo.codigo(),
            direccion: e.direccion.as_str(),
            numero: &e.numero,
            cude: &e.cude,
            estado: e.estado.as_str(),
            codigo_dian: e.codigo_dian.as_deref(),
            emitido_en: fecha(e.emitido_en),
        })
        .collect()
}

fn vista<'a>(d: &'a DocumentoRecibido, ev: &'a [EventoRadian]) -> Recibido<'a> {
    Recibido {
        id: d.id,
        cufe: &d.cufe,
        numero: &d.numero,
        tipo_documento: &d.tipo_documento,
        nit_proveedor: &d.nit_proveedor,
        emitida_en: fecha(d.emitida_en),
        forma_pago: d.forma_pago.as_deref(),
        moneda: &d.moneda,
        valor_total: fe_domain::formato_monto(d.valor_total),
        estado: d.estado.as_str(),
        codigo_dian: d.codigo_dian.as_deref(),
        estado_radian: estado_radian(ev).as_str(),
        recibido_en: fecha(d.recibido_en),
        eventos: vista_eventos(ev),
    }
}

/// `POST /v1/recepcion`.
pub async fn recibir(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let llave = llave_idempotencia(&h)?;
    let hash = sha256(&[b"POST /v1/recepcion\n", &cuerpo]);
    let emisor = emisor(s, &c).await?;
    if let Some(r) = idempotencia_previa(s, emisor.id, &llave, &hash).await? {
        return Ok(r);
    }
    let anclas = anclas(s, &emisor).await?;
    let datos = cuerpo.clone();
    let (ad, f, valor_total) =
        tokio::task::spawn_blocking(move || verificar_recibido(&datos, &anclas))
            .await
            .map_err(|_| ErrorApi::Interno)??;
    if f.doc_adquirente != emisor.nit {
        tracing::warn!(cufe = %f.cufe, nit_emisor = %emisor.nit, codigo = "adquirente_ajeno", "documento recibido para otro adquirente");
        return Err(ErrorApi::Validacion(
            "el adquirente de la factura no es el emisor autenticado".into(),
        ));
    }
    if f.ambiente != emisor.ambiente.to_string() {
        return Err(ErrorApi::Validacion(
            "la factura es de otro ambiente (producción / pruebas)".into(),
        ));
    }
    if let Some(previo) = s
        .lecturas
        .documento_recibido_por_cufe(emisor.id, &f.cufe)
        .await
        .map_err(interno)?
    {
        return Err(ErrorApi::Conflicto(
            "ya_recibido",
            format!("la factura ya se recibió: /v1/recepcion/{}", previo.id),
        ));
    }
    let id = Uuid::new_v4();
    let instante = ahora();
    let base = carpeta(&emisor.nit, instante, "recibidos", id);
    let nuevo = NuevoDocumentoRecibido {
        id,
        cufe: f.cufe.clone(),
        numero: f.numero.clone(),
        tipo_documento: f.tipo_documento.clone(),
        ambiente: emisor.ambiente,
        nit_proveedor: f.nit_proveedor.clone(),
        tipo_doc_proveedor: f.tipo_doc_proveedor.clone(),
        tipo_org_proveedor: if f.tipo_org_proveedor == "2" { 2 } else { 1 },
        razon_social_cifrada: cifrar_razon_social(
            &s.pii,
            emisor.id,
            &f.nit_proveedor,
            &f.razon_social_proveedor,
        )
        .map_err(|_| ErrorApi::Interno)?,
        clave_version: s.pii.version(),
        emitida_en: f.emitida_en,
        forma_pago: f.forma_pago.clone().filter(|x| x == "1" || x == "2"),
        moneda: f.moneda.clone(),
        valor_total,
        llave_attached: format!("{base}/attached-document.xml"),
        sha256_attached: sha256(&[&ad]),
        llave_xml: format!("{base}/factura.xml"),
        sha256_xml: sha256(&[&f.xml_factura]),
    };
    let _turno = tokio::time::timeout(s.espera_emision, Arc::clone(&s.emisiones).acquire_owned())
        .await
        .map_err(|_| {
            ErrorApi::NoDisponible("servicio saturado; reintente con la misma Idempotency-Key")
        })?
        .map_err(|_| ErrorApi::Interno)?;
    let mut em = match s
        .store
        .iniciar_emision(emisor.id, &llave, &hash, s.vigencia_idempotencia)
        .await
        .map_err(interno)?
    {
        InicioEmision::Nueva(em) => em,
        InicioEmision::Repetida(r) => return Ok(respuesta_repetida(r)),
        InicioEmision::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
    };
    em.registrar_recibido(&nuevo).await.map_err(|e| match e {
        ErrorStore::Duplicado(_) => {
            ErrorApi::Conflicto("ya_recibido", "la factura ya se recibió".into())
        }
        otro => interno(otro),
    })?;
    guardar(s, &nuevo.llave_attached, ad, &f.cufe, &emisor.nit).await?;
    guardar(
        s,
        &nuevo.llave_xml,
        f.xml_factura.clone(),
        &f.cufe,
        &emisor.nit,
    )
    .await?;
    em.auditar(
        &EventoAuditoria::nuevo(emisor.id, "recepcion.recibido", Some(id))
            .con("cufe", f.cufe.clone())
            .con("nit_proveedor", f.nit_proveedor.clone())
            .con("sha256_attached", hex(&nuevo.sha256_attached))
            .con("cliente", c.id.clone()),
    )
    .await
    .map_err(interno)?;
    let doc = DocumentoRecibido {
        id,
        emisor_id: emisor.id,
        cufe: nuevo.cufe.clone(),
        numero: nuevo.numero.clone(),
        tipo_documento: nuevo.tipo_documento.clone(),
        ambiente: nuevo.ambiente,
        nit_proveedor: nuevo.nit_proveedor.clone(),
        tipo_doc_proveedor: nuevo.tipo_doc_proveedor.clone(),
        tipo_org_proveedor: nuevo.tipo_org_proveedor,
        razon_social_cifrada: Vec::new(),
        clave_version: nuevo.clave_version,
        emitida_en: nuevo.emitida_en,
        forma_pago: nuevo.forma_pago.clone(),
        moneda: nuevo.moneda.clone(),
        valor_total: nuevo.valor_total,
        estado: EstadoRecibido::Recibido,
        codigo_dian: None,
        llave_attached: nuevo.llave_attached.clone(),
        sha256_attached: Vec::new(),
        llave_xml: nuevo.llave_xml.clone(),
        sha256_xml: Vec::new(),
        recibido_en: instante,
    };
    let cuerpo_resp = serde_json::to_vec(&vista(&doc, &[])).map_err(|_| ErrorApi::Interno)?;
    em.guardar_respuesta(201, &cuerpo_resp, None)
        .await
        .map_err(interno)?;
    em.confirmar().await.map_err(interno)?;
    tracing::info!(cufe = %f.cufe, nit_emisor = %emisor.nit, estado = "recibido", "documento recibido en el buzón");
    Ok(creado(cuerpo_resp, &format!("/v1/recepcion/{id}")))
}

/// `GET /v1/recepcion/{id}`.
pub async fn consultar(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let emisor = emisor(s, &c).await?;
    let d = s
        .lecturas
        .documento_recibido(emisor.id, id)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::NoEncontrado)?;
    let ev = s.lecturas.eventos_de_recibido(id).await.map_err(interno)?;
    Ok(axum::Json(vista(&d, &ev)).into_response())
}

// ---------------------------------------------------------------------------
// POST /v1/recepcion/{id}/eventos
// ---------------------------------------------------------------------------

/// Persona que recibió (030, 032).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonaSolicitud {
    /// Tipo de documento (`13` cédula, `31` NIT, …).
    pub tipo_documento: TipoDocumentoIdentidad,
    /// Número.
    pub numero: String,
    /// Nombres.
    pub nombres: String,
    /// Apellidos.
    pub apellidos: String,
    /// Cargo.
    pub cargo: Option<String>,
    /// Área.
    pub area: Option<String>,
}

/// Cuerpo de `POST /v1/recepcion/{id}/eventos`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolicitudEvento {
    /// `030`, `031`, `032` o `033`.
    pub tipo: TipoEvento,
    /// Concepto del reclamo (`031`): `01`-`04`.
    pub concepto: Option<ConceptoReclamo>,
    /// Quien recibió (`030`, `032`).
    pub persona: Option<PersonaSolicitud>,
    /// Nota libre.
    pub nota: Option<String>,
}

struct EntradaEvento {
    datos: DatosEvento,
    pin: PinSoftware,
    firmador: Arc<dyn Signer>,
    instante: OffsetDateTime,
}

fn generar_y_firmar(e: EntradaEvento) -> Result<(Vec<u8>, String), ErrorApi> {
    let x = generar_evento(&e.datos, &e.pin).map_err(|x| ErrorApi::Validacion(x.to_string()))?;
    let f = x
        .firmar(e.firmador.as_ref(), &OpcionesFirma::en(e.instante))
        .map_err(|x| {
            tracing::error!(error = %x, "error de firma del evento");
            ErrorApi::Interno
        })?;
    let ev = verificar_cude_evento(f.xml(), &e.pin).map_err(|x| {
        tracing::error!(error = %x, "el CUDE del evento firmado no verifica");
        ErrorApi::Interno
    })?;
    Ok((f.into_xml(), ev.cude))
}

/// Texto libre de la solicitud: `min..=max` caracteres, sin controles
/// (salvo salto de línea en la nota).
fn texto_valido(t: &str, max: usize, campo: &str, saltos: bool) -> Result<(), ErrorApi> {
    let n = t.chars().count();
    if t.trim().is_empty()
        || n > max
        || t.chars()
            .any(|c| c.is_control() && !(saltos && (c == '\n' || c == '\r' || c == '\t')))
    {
        return Err(ErrorApi::Validacion(format!(
            "{campo}: entre 1 y {max} caracteres, sin caracteres de control"
        )));
    }
    Ok(())
}

impl SolicitudEvento {
    /// Longitudes del anexo: `Person/ID` sin DV ni guion (el DV va en
    /// `@schemeID`; 1-20), `FirstName`/`FamilyName`/`JobTitle`/
    /// `OrganizationDepartment` 1-100 (AAH15-AAH18), `cbc:Note` 1-10000
    /// (AAD11).
    fn validar(&self) -> Result<(), ErrorApi> {
        if let Some(p) = &self.persona {
            if !(1..=20).contains(&p.numero.len())
                || !p.numero.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(ErrorApi::Validacion(
                    "persona.numero: 1-20 caracteres alfanuméricos, sin DV ni guion".into(),
                ));
            }
            if p.tipo_documento == TipoDocumentoIdentidad::Nit
                && !p.numero.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ErrorApi::Validacion(
                    "persona.numero: un NIT lleva solo dígitos (sin DV ni guion)".into(),
                ));
            }
            texto_valido(&p.nombres, 100, "persona.nombres", false)?;
            texto_valido(&p.apellidos, 100, "persona.apellidos", false)?;
            if let Some(c) = &p.cargo {
                texto_valido(c, 100, "persona.cargo", false)?;
            }
            if let Some(a) = &p.area {
                texto_valido(a, 100, "persona.area", false)?;
            }
        }
        if let Some(n) = &self.nota {
            texto_valido(n, 10_000, "nota", true)?;
        }
        Ok(())
    }
}

/// `ReceiverParty` del evento: el proveedor, con el tipo de documento y
/// de persona que traía su factura (AAG08, AAG23).
fn receptor_proveedor(
    d: &DocumentoRecibido,
    razon_social: String,
) -> Result<ParteEvento, ErrorApi> {
    let tipo = TipoDocumentoIdentidad::try_from(d.tipo_doc_proveedor.as_str())
        .map_err(|_| ErrorApi::Interno)?;
    let dv = (tipo == TipoDocumentoIdentidad::Nit)
        .then(|| calcular_dv(&d.nit_proveedor))
        .flatten();
    Ok(ParteEvento {
        razon_social,
        identificacion: Identificacion::nueva(tipo, &d.nit_proveedor, dv)
            .map_err(|_| ErrorApi::Interno)?,
        tipo_organizacion: if d.tipo_org_proveedor == 2 {
            TipoOrganizacion::PersonaNatural
        } else {
            TipoOrganizacion::PersonaJuridica
        },
    })
}

fn orden(e: &fe_domain::radian::ErrorRadian) -> ErrorApi {
    ErrorApi::Conflicto("orden_radian", format!("{}: {e}", e.regla()))
}

fn parte_de_tercero(t: &Tercero) -> ParteEvento {
    ParteEvento {
        razon_social: t.razon_social.clone(),
        identificacion: t.identificacion.clone(),
        tipo_organizacion: t.tipo_organizacion,
    }
}

/// `POST /v1/recepcion/{id}/eventos`.
pub async fn emitir_evento(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let llave = llave_idempotencia(&h)?;
    let ruta = format!("POST /v1/recepcion/{id}/eventos\n");
    let hash = sha256(&[ruta.as_bytes(), &cuerpo]);
    let sol: SolicitudEvento = json(&cuerpo)?;
    sol.validar()?;
    let emisor = emisor(s, &c).await?;
    if let Some(r) = idempotencia_previa(s, emisor.id, &llave, &hash).await? {
        return Ok(r);
    }
    // Los eventos no tienen esquema de contingencia: se generan cuando se
    // supera el inconveniente (anexo §12.1, pág. 679).
    if s.contingencia_forzada.contains(&emisor.nit)
        || s.lecturas
            .periodo_abierto(emisor.id)
            .await
            .map_err(interno)?
            .is_some()
    {
        return Err(ErrorApi::Conflicto(
            "evento_en_contingencia",
            "los eventos no se emiten en contingencia: reintente después del \
             restablecimiento, con la misma Idempotency-Key"
                .into(),
        ));
    }
    if sol.tipo.lo_emite_el_facturador() {
        return Err(ErrorApi::Validacion(
            "la aceptación tácita (034) la emite el facturador, no el adquirente".into(),
        ));
    }
    let d = s
        .lecturas
        .documento_recibido(emisor.id, id)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::NoEncontrado)?;
    if d.estado != EstadoRecibido::Validado {
        return Err(ErrorApi::Conflicto(
            "recibido_no_validado",
            format!(
                "el documento está {}: los eventos exigen la validación de la DIAN",
                d.estado.as_str()
            ),
        ));
    }
    let firmador = s
        .firmador
        .clone()
        .ok_or(ErrorApi::NoDisponible("firma no configurada"))?;
    let tercero: Tercero = serde_json::from_value(emisor.datos.clone()).map_err(|_| {
        tracing::error!(nit_emisor = %emisor.nit, "datos del emisor inválidos en la base");
        ErrorApi::Interno
    })?;
    let persona = match sol.persona {
        Some(p) => Some(PersonaEvento {
            identificacion: Identificacion::nueva(
                p.tipo_documento,
                &p.numero,
                (p.tipo_documento == TipoDocumentoIdentidad::Nit)
                    .then(|| calcular_dv(&p.numero))
                    .flatten(),
            )
            .map_err(|x| ErrorApi::Validacion(x.to_string()))?,
            nombres: p.nombres,
            apellidos: p.apellidos,
            cargo: p.cargo,
            area: p.area,
        }),
        None => None,
    };
    let razon_social = razon_social_proveedor(&s.pii, &d).map_err(|_| ErrorApi::Interno)?;
    let receptor = receptor_proveedor(&d, razon_social.expose_secret().to_owned())?;
    let software = s
        .secretos
        .software(&emisor.secretos_ref)
        .await
        .map_err(|x| {
            tracing::error!(nit_emisor = %emisor.nit, error = %x, "secretos del software");
            ErrorApi::NoDisponible("secretos de emisión")
        })?;
    // Orden sin bloquear (falla rápido, sin gastar número); se revalida
    // dentro de la transacción con la factura bloqueada.
    let vistos = s.lecturas.eventos_de_recibido(id).await.map_err(interno)?;
    validar_evento(&historial(&vistos), sol.tipo, ahora(), &s.plazos).map_err(|x| orden(&x))?;
    let _turno = tokio::time::timeout(s.espera_emision, Arc::clone(&s.emisiones).acquire_owned())
        .await
        .map_err(|_| {
            ErrorApi::NoDisponible("servicio saturado; reintente con la misma Idempotency-Key")
        })?
        .map_err(|_| ErrorApi::Interno)?;
    // Número en una sentencia autónoma, antes de abrir la transacción: el
    // bloqueo de `consecutivos_evento` no dura la firma ni la subida (ver
    // `Store::reservar_numero_evento`; un hueco se admite).
    let numero = s
        .store
        .reservar_numero_evento(emisor.id)
        .await
        .map_err(interno)?;
    let mut em = match s
        .store
        .iniciar_emision(emisor.id, &llave, &hash, s.vigencia_idempotencia)
        .await
        .map_err(interno)?
    {
        InicioEmision::Nueva(em) => em,
        InicioEmision::Repetida(r) => return Ok(respuesta_repetida(r)),
        InicioEmision::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
    };
    let previos = em
        .historial_bloqueado(Objetivo::Recibido(id))
        .await
        .map_err(interno)?;
    let instante = ahora();
    validar_evento(&historial(&previos), sol.tipo, instante, &s.plazos).map_err(|x| orden(&x))?;
    let datos = DatosEvento {
        tipo: sol.tipo,
        concepto: sol.concepto,
        numero: numero.clone(),
        emision: FechaHora::nueva(instante).map_err(|_| ErrorApi::Interno)?,
        emisor: parte_de_tercero(&tercero),
        receptor,
        referencia: ReferenciaEvento {
            numero: d.numero.clone(),
            cufe: fe_domain::Cufe::try_from(d.cufe.as_str()).map_err(|_| ErrorApi::Interno)?,
            tipo_documento: d.tipo_documento.clone(),
        },
        persona,
        notas: sol.nota.into_iter().collect(),
        ambiente: if emisor.ambiente == 1 {
            fe_crypto::Ambiente::Produccion
        } else {
            fe_crypto::Ambiente::Pruebas
        },
        software_id: software.software_id,
        proveedor: tercero.identificacion.clone(),
    };
    let (xml, cude) = tokio::task::spawn_blocking(move || {
        generar_y_firmar(EntradaEvento {
            datos,
            pin: software.pin,
            firmador,
            instante,
        })
    })
    .await
    .map_err(|_| ErrorApi::Interno)??;
    let evento_id = Uuid::new_v4();
    let llave_xml = format!(
        "{}/evento-{}.xml",
        carpeta(&emisor.nit, instante, "eventos", evento_id),
        sol.tipo.codigo()
    );
    let nuevo = NuevoEventoRadian {
        id: evento_id,
        direccion: Direccion::Emitido,
        documento_id: None,
        recibido_id: Some(id),
        tipo: sol.tipo,
        numero: numero.clone(),
        cude: cude.clone(),
        emitido_en: instante,
        concepto: sol.concepto.map(|x| x.codigo().to_owned()),
        llave_xml: llave_xml.clone(),
        sha256_xml: sha256(&[&xml]),
    };
    em.registrar_evento(&nuevo).await.map_err(|x| match x {
        ErrorStore::Duplicado(_) => orden(&fe_domain::radian::ErrorRadian::Duplicado(sol.tipo)),
        otro => interno(otro),
    })?;
    guardar(s, &llave_xml, xml, &d.cufe, &emisor.nit).await?;
    em.auditar(
        &EventoAuditoria::nuevo(emisor.id, "radian.emitido", Some(evento_id))
            .con("tipo", sol.tipo.codigo())
            .con("cude", cude.clone())
            .con("cufe", d.cufe.clone())
            .con("cliente", c.id.clone()),
    )
    .await
    .map_err(interno)?;
    let cuerpo_resp = serde_json::to_vec(&serde_json::json!({
        "id": evento_id,
        "recibido_id": id,
        "tipo": sol.tipo.codigo(),
        "numero": numero,
        "cude": cude,
        "estado": "firmado",
        "emitido_en": fecha(instante),
    }))
    .map_err(|_| ErrorApi::Interno)?;
    em.guardar_respuesta(201, &cuerpo_resp, None)
        .await
        .map_err(interno)?;
    em.confirmar().await.map_err(interno)?;
    tracing::info!(cufe = %d.cufe, nit_emisor = %emisor.nit, estado = "firmado", tipo = sol.tipo.codigo(), "evento RADIAN emitido");
    Ok(creado(cuerpo_resp, &format!("/v1/recepcion/{id}")))
}

// ---------------------------------------------------------------------------
// POST /v1/documentos/{id}/eventos-recibidos
// ---------------------------------------------------------------------------

/// `POST /v1/documentos/{id}/eventos-recibidos`: evento (XML firmado) que
/// el adquirente generó sobre una factura propia. Se verifica la firma con
/// las anclas del buzón, que referencie el CUFE de la factura, que lo emita
/// su adquirente (comparando la huella HMAC, sin descifrar) y que el
/// receptor sea el emisor; luego el orden.
pub async fn registrar_evento_recibido(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    let s = servicios(&e)?;
    let llave = llave_idempotencia(&h)?;
    let ruta = format!("POST /v1/documentos/{id}/eventos-recibidos\n");
    let hash = sha256(&[ruta.as_bytes(), &cuerpo]);
    if cuerpo.len() > MAX_EVENTO_RECIBIDO {
        return Err(ErrorApi::Validacion("evento demasiado grande".into()));
    }
    let emisor = emisor(s, &c).await?;
    if let Some(r) = idempotencia_previa(s, emisor.id, &llave, &hash).await? {
        return Ok(r);
    }
    let anclas = anclas(s, &emisor).await?;
    let doc = s
        .lecturas
        .documento(emisor.id, id)
        .await
        .map_err(interno)?
        .ok_or(ErrorApi::NoEncontrado)?;
    if doc.clase != ClaseDocumento::Factura || doc.estado != EstadoDocumento::Aceptado {
        return Err(ErrorApi::Conflicto(
            "factura_no_aceptada",
            "los eventos RADIAN aplican a facturas aceptadas por la DIAN".into(),
        ));
    }
    let datos = cuerpo.to_vec();
    let (ev, firmante) = tokio::task::spawn_blocking(move || {
        let v = verificar_firma_con(
            &datos,
            &anclas,
            &OpcionesVerificacion::en(OffsetDateTime::now_utc()),
        )
        .map_err(|x| ErrorApi::Validacion(format!("firma del evento inválida: {x}")))?;
        let ev = leer_evento(&datos)
            .map_err(|x| ErrorApi::Validacion(format!("evento inválido: {x}")))?;
        Ok::<_, ErrorApi>((ev, v.firmante))
    })
    .await
    .map_err(|_| ErrorApi::Interno)??;
    if !numero_valido(&ev.numero) {
        return Err(ErrorApi::Validacion(
            "cbc:ID del evento: 1-50 caracteres alfanuméricos, '-' o '_' (AAD05)".into(),
        ));
    }
    let ambiente_ev = if ev.ambiente == fe_crypto::Ambiente::Produccion {
        1
    } else {
        2
    };
    if ambiente_ev != emisor.ambiente {
        return Err(ErrorApi::Validacion(
            "el evento es de otro ambiente (ProfileExecutionID distinto al del emisor)".into(),
        ));
    }
    if ev.tipo.lo_emite_el_facturador() {
        return Err(ErrorApi::Validacion("la 034 la emite el facturador".into()));
    }
    if ev.cufe_referencia != doc.cufe || ev.id_referencia != doc.numero {
        return Err(ErrorApi::Validacion(
            "el evento no referencia esta factura".into(),
        ));
    }
    if ev.doc_receptor != emisor.nit {
        return Err(ErrorApi::Validacion(
            "el receptor del evento no es el emisor de la factura".into(),
        ));
    }
    let huella = s
        .lecturas
        .huella_adquirente(doc.id)
        .await
        .map_err(interno)?;
    let tipo = ev.esquema_emisor.as_deref().unwrap_or("31");
    if s.pii.huella(emisor.id, tipo, &ev.nit_emisor).as_slice() != huella.as_slice() {
        tracing::warn!(cufe = %doc.cufe, nit_emisor = %emisor.nit, codigo = "emisor_evento_ajeno", "evento de alguien que no es el adquirente");
        return Err(ErrorApi::Validacion(
            "el evento no lo emite el adquirente de la factura".into(),
        ));
    }
    if !firmado_por(&firmante, &ev.nit_emisor) {
        tracing::warn!(cufe = %doc.cufe, nit_emisor = %emisor.nit, codigo = "firmante_ajeno", "evento firmado con un certificado que no es del adquirente");
        return Err(ErrorApi::Validacion(
            "el certificado que firma el evento no es del adquirente (SenderParty)".into(),
        ));
    }
    let _turno = tokio::time::timeout(s.espera_emision, Arc::clone(&s.emisiones).acquire_owned())
        .await
        .map_err(|_| {
            ErrorApi::NoDisponible("servicio saturado; reintente con la misma Idempotency-Key")
        })?
        .map_err(|_| ErrorApi::Interno)?;
    let mut em = match s
        .store
        .iniciar_emision(emisor.id, &llave, &hash, s.vigencia_idempotencia)
        .await
        .map_err(interno)?
    {
        InicioEmision::Nueva(em) => em,
        InicioEmision::Repetida(r) => return Ok(respuesta_repetida(r)),
        InicioEmision::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
    };
    let previos = em
        .historial_bloqueado(Objetivo::Documento(id))
        .await
        .map_err(interno)?;
    validar_evento(&historial(&previos), ev.tipo, ev.emision, &s.plazos).map_err(|x| orden(&x))?;
    let evento_id = Uuid::new_v4();
    let llave_xml = format!(
        "{}/evento-{}.xml",
        carpeta(&emisor.nit, ahora(), "eventos-recibidos", evento_id),
        ev.tipo.codigo()
    );
    let nuevo = NuevoEventoRadian {
        id: evento_id,
        direccion: Direccion::Recibido,
        documento_id: Some(id),
        recibido_id: None,
        tipo: ev.tipo,
        numero: ev.numero.clone(),
        cude: ev.cude.clone(),
        emitido_en: ev.emision,
        concepto: ev.concepto.map(|x| x.codigo().to_owned()),
        llave_xml: llave_xml.clone(),
        sha256_xml: sha256(&[&cuerpo]),
    };
    em.registrar_evento(&nuevo).await.map_err(|x| match x {
        ErrorStore::Duplicado(_) => orden(&fe_domain::radian::ErrorRadian::Duplicado(ev.tipo)),
        otro => interno(otro),
    })?;
    guardar(s, &llave_xml, cuerpo.to_vec(), &doc.cufe, &emisor.nit).await?;
    em.auditar(
        &EventoAuditoria::nuevo(emisor.id, "radian.recibido", Some(evento_id))
            .con("tipo", ev.tipo.codigo())
            .con("cude", ev.cude.clone())
            .con("cufe", doc.cufe.clone())
            .con("cliente", c.id.clone()),
    )
    .await
    .map_err(interno)?;
    let cuerpo_resp = serde_json::to_vec(&serde_json::json!({
        "id": evento_id,
        "documento_id": id,
        "tipo": ev.tipo.codigo(),
        "numero": ev.numero,
        "cude": ev.cude,
        "estado": "registrado",
        "emitido_en": fecha(ev.emision),
    }))
    .map_err(|_| ErrorApi::Interno)?;
    em.guardar_respuesta(201, &cuerpo_resp, None)
        .await
        .map_err(interno)?;
    em.confirmar().await.map_err(interno)?;
    tracing::info!(cufe = %doc.cufe, nit_emisor = %emisor.nit, estado = "registrado", tipo = ev.tipo.codigo(), "evento RADIAN del adquirente registrado");
    Ok(creado(cuerpo_resp, &format!("/v1/documentos/{id}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificado_sin_identificacion_no_firma_por_nadie() {
        let pki = fe_crypto::pruebas::PkiPruebas::global();
        assert!(pki.raiz.identificaciones().is_empty());
        assert!(!firmado_por(&pki.raiz, "900000001"));
        assert!(firmado_por(&pki.vigente.certificado, "900000001"));
    }

    #[test]
    fn sin_crl_solo_en_pruebas() {
        let pki = fe_crypto::pruebas::PkiPruebas::global();
        let sin = AnclaConfianza::sin_crl_solo_desarrollo(vec![pki.raiz.clone()], vec![]);
        assert!(!crl_admitida(1, &sin));
        assert!(crl_admitida(2, &sin));
        assert!(crl_admitida(1, &pki.ancla()));
    }

    #[test]
    fn solicitud_de_evento_con_limites() {
        let s = |v: serde_json::Value| -> SolicitudEvento {
            serde_json::from_value(v).unwrap_or_else(|_| SolicitudEvento {
                tipo: TipoEvento::Acuse,
                concepto: None,
                persona: None,
                nota: Some(String::new()),
            })
        };
        let p = |numero: &str, tipo: &str| {
            serde_json::json!({"tipo": "030", "persona": {
                "tipo_documento": tipo, "numero": numero, "nombres": "A", "apellidos": "B"}})
        };
        assert!(s(p("1020304050", "13")).validar().is_ok());
        assert!(s(p("900108281", "31")).validar().is_ok());
        assert!(s(p("900108281-2", "31")).validar().is_err());
        assert!(s(p("90010828A", "31")).validar().is_err());
        assert!(s(p(&"1".repeat(21), "13")).validar().is_err());
        assert!(
            s(serde_json::json!({"tipo": "033", "nota": "x".repeat(10_001)}))
                .validar()
                .is_err()
        );
        assert!(
            s(serde_json::json!({"tipo": "033", "nota": "línea 1\nlínea 2"}))
                .validar()
                .is_ok()
        );
        assert!(
            s(serde_json::json!({"tipo": "033", "nota": "a\u{0}b"}))
                .validar()
                .is_err()
        );
    }

    #[test]
    fn extraer_xml_y_zip() {
        assert_eq!(extraer(b"<x/>").ok(), Some(b"<x/>".to_vec()));
        let z = fe_dian::zip::empaquetar(&[
            ("ad.xml", b"<x/>".as_slice()),
            ("ad.pdf", b"%PDF".as_slice()),
        ])
        .unwrap_or_default();
        assert_eq!(extraer(&z).ok(), Some(b"<x/>".to_vec()));
        let dos = fe_dian::zip::empaquetar(&[
            ("a.xml", b"<x/>".as_slice()),
            ("b.xml", b"<y/>".as_slice()),
        ])
        .unwrap_or_default();
        assert!(extraer(&dos).is_err());
        assert!(extraer(&vec![b' '; MAX_RECEPCION + 1]).is_err());
    }
}
