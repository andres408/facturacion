//! `POST /v1/facturas`, `/v1/notas-credito`, `/v1/notas-debito`.
//!
//! # Flujo (una sola transacción de Postgres)
//!
//! 1. `Idempotency-Key` obligatoria; hash SHA-256 de método, ruta y cuerpo.
//!    Se consulta la llave (pool de lecturas): si la petición ya se atendió,
//!    se devuelve la respuesta guardada sin exigir firmador ni secretos.
//! 2. Validar el JSON con `fe-domain` (con un número provisional) **antes**
//!    de abrir la transacción: los errores de contenido no bloquean nada.
//!    Se precargan el PIN/SoftwareID y la clave técnica de los rangos
//!    candidatos (Vault fuera del bloqueo).
//! 3. Turno de emisión (semáforo menor que el pool de emisión; 503 si no
//!    llega a tiempo). Transacción: reservar la llave de idempotencia (una petición
//!    concurrente con la misma llave espera aquí y luego recibe la misma
//!    respuesta), asignar el número (`FOR UPDATE` del rango).
//! 4. En `spawn_blocking`: construir el documento con el número real,
//!    generar el UBL, firmar con el `Signer` y **verificar el CUFE/CUDE**
//!    recalculándolo desde el XML firmado.
//! 5. Insertar adquirente (cifrado), documento (`firmado`), artefacto con
//!    el XML firmado **en la base** (`contenido`, llave y SHA-256, pendiente
//!    de subir) y el evento `enviar_dian` del outbox.
//! 6. Auditoría encadenada y respuesta de idempotencia; `COMMIT`; `201`.
//!
//! # El almacén (MinIO) fuera de la emisión
//!
//! Desde la migración `20261224000001_xml_en_base` la emisión no habla con
//! MinIO: el XML queda en `artefactos.contenido` en la misma transacción y
//! el worker lo sube después (`fe_store::subidas`, `If-None-Match: *` y
//! verificación del SHA-256), y luego libera los bytes de la base.
//!
//! - MinIO lento o caído no alarga el bloqueo del rango ni impide emitir
//!   (201): la subida se reintenta y, si se atrasa más de
//!   `FE_WORKER_SUBIDA_ATRASO_MIN`, salta la alarma `FeSubidaAtrasada`.
//! - Un `COMMIT` fallido revierte todo (número, documento, artefacto,
//!   outbox, idempotencia) y no deja objetos huérfanos en el almacén: aún
//!   no se subió nada.
//! - `GET /v1/documentos/{id}/xml` y el envío a la DIAN leen de la base
//!   mientras el XML no se haya liberado; después, del almacén.
//!
//! Nunca queda un número consumido sin documento, ni un documento sin XML.
//!
//! # Contingencia tipo 03 (Fase 6B, ver [`crate::contingencia`])
//!
//! Con un periodo de contingencia abierto para el emisor (bloqueado
//! `FOR SHARE` en la transacción, antes del rango: un restablecimiento
//! concurrente espera a esta emisión):
//!
//! - Las facturas `01` (o `03` explícito) se emiten como **tipo 03** con el
//!   rango de contingencia (sin clave técnica; CUDE con el PIN) y el
//!   `AdditionalDocumentReference` de la factura de talonario; una `02`
//!   responde 409 (`exportacion_en_contingencia`). Fuera de contingencia
//!   un `03` responde 409 (`contingencia_inactiva`); el `04` (falla de la
//!   DIAN) nunca se pide desde el ERP: 422.
//! - El `enviar_dian` queda **retenido** y se encola `entregar_contingencia`
//!   (el worker envía al adquirente el PDF de la factura de talonario, sin
//!   el XML: la Res. 000227 solo prevé entregar sin validación el XML en
//!   las fallas de la DIAN, num. 1.3).
//! - Las notas responden 409 (`nota_en_contingencia`): no tienen esquema de
//!   contingencia y se generan al superarse el inconveniente (anexo pág.
//!   679).
//! - Una 03 rechazada se corrige con
//!   `POST /v1/documentos/{id}/transcripcion` ([`volver_a_transcribir`]):
//!   documento nuevo del mismo periodo, aunque ya esté restablecido, con la
//!   referencia al talonario original y transmisión inmediata.

use std::sync::Arc;

use aws_lc_rs::digest;
use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fe_crypto::xades::OpcionesFirma;
use fe_crypto::{ClaveTecnica, PinSoftware, Signer};
use fe_domain::catalogos::TipoFactura;
use fe_domain::{Cufe, FechaHora, OFFSET_COLOMBIA, ReferenciaFactura, Tercero};
use fe_store::auditoria::EventoAuditoria;
use fe_store::{
    ClaseDocumento, ErrorStore, EstadoDocumento, EstadoIdempotencia, EventoOutbox, InicioEmision,
    NuevoArtefacto, NuevoDocumento, TipoArtefacto,
};
use fe_ubl::{Ambiente, ContextoEmision, Numeracion, SecretoCufe};
use rust_decimal::Decimal;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Estado;
use crate::autenticacion::Cliente;
use crate::problema::ErrorApi;
use crate::servicios::Servicios;
use crate::solicitudes::{DocumentoDominio, ReferenciaSolicitud, Solicitud};

/// Cabecera de idempotencia.
pub const IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Cabecera que marca una respuesta repetida.
pub const IDEMPOTENT_REPLAYED: &str = "idempotent-replayed";

/// Respuesta `201`.
#[derive(Debug, Serialize)]
struct Creado<'a> {
    id: Uuid,
    clase: &'static str,
    numero: &'a str,
    cufe: &'a str,
    estado: &'static str,
    emitido_en: String,
    enlaces: Enlaces,
    #[serde(skip_serializing_if = "Option::is_none")]
    contingencia: Option<ContingenciaCreado>,
}

/// Documento emitido en contingencia: su transmisión a la DIAN queda
/// retenida hasta el restablecimiento.
#[derive(Debug, Serialize)]
struct ContingenciaCreado {
    periodo_id: Uuid,
    transmision: &'static str,
    /// Transcripción rechazada que esta corrige.
    #[serde(skip_serializing_if = "Option::is_none")]
    reemplaza_id: Option<Uuid>,
}

/// Nota que se agrega a la factura tipo 03 (sale en la representación
/// gráfica de la factura de talonario).
pub const NOTA_CONTINGENCIA: &str = "Factura de talonario expedida en contingencia por \
    inconveniente tecnológico del facturador electrónico; se transcribe como factura tipo 03 \
    y se transmite a la DIAN dentro de las 48 horas siguientes a su superación (Res. DIAN \
    000227 de 2025, art. 1.5.1.5.7.1, num. 1.1).";

#[derive(Debug, Serialize)]
struct Enlaces {
    documento: String,
    xml: String,
    pdf: String,
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

pub(crate) fn sha256(partes: &[&[u8]]) -> [u8; 32] {
    let mut c = digest::Context::new(&digest::SHA256);
    for p in partes {
        c.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// `Idempotency-Key` válida: 1 a 255 caracteres ASCII visibles.
pub(crate) fn llave_idempotencia(h: &HeaderMap) -> Result<String, ErrorApi> {
    let v = h
        .get(IDEMPOTENCY_KEY)
        .ok_or(ErrorApi::FaltaLlaveIdempotencia)?;
    let b = v.as_bytes();
    if b.is_empty() || b.len() > 255 || !b.iter().all(u8::is_ascii_graphic) {
        return Err(ErrorApi::LlaveIdempotenciaInvalida);
    }
    Ok(String::from_utf8_lossy(b).into_owned())
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(cuerpo: &[u8]) -> Result<T, ErrorApi> {
    serde_json::from_slice(cuerpo).map_err(|e| {
        use serde_json::error::Category;
        match e.classify() {
            Category::Syntax | Category::Eof | Category::Io => {
                ErrorApi::JsonInvalido(format!("línea {}, columna {}", e.line(), e.column()))
            }
            // El mensaje de serde describe el campo y lo esperado; es el
            // propio contenido del cliente y no se registra en logs.
            Category::Data => ErrorApi::Validacion(e.to_string()),
        }
    })
}

/// Ahora en Bogotá, sin fracciones de segundo.
pub(crate) fn ahora() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc().to_offset(OFFSET_COLOMBIA);
    t.replace_nanosecond(0).unwrap_or(t)
}

fn error_store(e: ErrorStore, clase: ClaseDocumento) -> ErrorApi {
    match e {
        ErrorStore::RangoAgotado(_) => ErrorApi::Conflicto(
            "rango_agotado",
            format!("el rango de numeración de {clase} está agotado"),
        ),
        ErrorStore::SinRangoVigente(_) => ErrorApi::Conflicto(
            "sin_rango_vigente",
            format!("no hay rango de numeración vigente para {clase}"),
        ),
        otro => {
            tracing::error!(error = %otro, sqlstate = ?otro.sqlstate(), "error de persistencia");
            if let ErrorStore::Bd(e) = &otro
                && es_timeout(e)
            {
                ErrorApi::NoDisponible(
                    "base de datos ocupada; reintente con la misma Idempotency-Key",
                )
            } else {
                ErrorApi::Interno
            }
        }
    }
}

/// Error de base transitorio (caída, saturada, timeout de bloqueo).
pub(crate) fn es_timeout(e: &fe_store_sqlx::Error) -> bool {
    match e {
        // Base caída o saturada: transitorio (503), no un error interno.
        fe_store_sqlx::Error::PoolTimedOut
        | fe_store_sqlx::Error::PoolClosed
        | fe_store_sqlx::Error::Io(_)
        | fe_store_sqlx::Error::Tls(_) => true,
        fe_store_sqlx::Error::Database(d) => {
            // lock_not_available, query_canceled (statement_timeout)
            matches!(d.code().as_deref(), Some("55P03" | "57014"))
        }
        _ => false,
    }
}

/// Re-exportación local de `sqlx` (vía `fe-store`) para clasificar errores.
use fe_store::sqlx as fe_store_sqlx;

/// Datos que salen del `spawn_blocking`.
struct Firmado {
    xml: Vec<u8>,
    cufe: String,
    tipo_documento: &'static str,
    moneda: &'static str,
    valor_bruto: Decimal,
    base_imponible: Decimal,
    valor_impuestos: Decimal,
    valor_total: Decimal,
}

enum ErrorFirmaDoc {
    Validacion(String),
    Interno(&'static str),
}

struct Entrada {
    solicitud: Solicitud,
    numero: String,
    emision: FechaHora,
    instante: OffsetDateTime,
    emisor: Tercero,
    referencia: Option<ReferenciaFactura>,
    contexto: ContextoEmision,
    clave: Option<ClaveTecnica>,
    pin: PinSoftware,
    firmador: Arc<dyn Signer>,
    talonario: Option<fe_ubl::TalonarioOriginal>,
}

/// Construye, genera, firma y verifica (bloqueante).
fn generar_y_firmar(e: Entrada) -> Result<Firmado, ErrorFirmaDoc> {
    let doc = e
        .solicitud
        .construir(&e.numero, e.emision, &e.emisor, e.referencia)
        .map_err(|x| ErrorFirmaDoc::Validacion(x.to_string()))?;
    let generado = match &doc {
        DocumentoDominio::Factura(f) if f.tipo() == TipoFactura::Talonario => match &e.talonario {
            Some(t) => fe_ubl::generar_transcripcion_corregida(f, &e.contexto, &e.pin, t),
            None => fe_ubl::generar_factura_contingencia(f, &e.contexto, &e.pin),
        },
        DocumentoDominio::Factura(f) => {
            let clave = e
                .clave
                .as_ref()
                .ok_or(ErrorFirmaDoc::Interno("factura sin clave técnica"))?;
            fe_ubl::generar_factura(f, &e.contexto, clave, &e.pin)
        }
        DocumentoDominio::NotaCredito(n) => fe_ubl::generar_nota_credito(n, &e.contexto, &e.pin),
        DocumentoDominio::NotaDebito(n) => fe_ubl::generar_nota_debito(n, &e.contexto, &e.pin),
    }
    .map_err(|x| ErrorFirmaDoc::Validacion(x.to_string()))?;
    let firmado = generado
        .firmar(e.firmador.as_ref(), &OpcionesFirma::en(e.instante))
        .map_err(|x| {
            tracing::error!(error = %x, "error de firma");
            ErrorFirmaDoc::Interno("firma")
        })?;
    let texto = std::str::from_utf8(firmado.xml()).map_err(|_| ErrorFirmaDoc::Interno("utf-8"))?;
    let secreto = if e.solicitud.usa_pin_en_cufe() {
        SecretoCufe::Pin(&e.pin)
    } else {
        SecretoCufe::ClaveTecnica(
            e.clave
                .as_ref()
                .ok_or(ErrorFirmaDoc::Interno("factura sin clave técnica"))?,
        )
    };
    let verificado = fe_ubl::verificar_cufe(texto, secreto).map_err(|x| {
        tracing::error!(error = %x, "el CUFE del XML firmado no verifica");
        ErrorFirmaDoc::Interno("cufe")
    })?;
    if verificado.as_str() != firmado.cufe().as_str() {
        return Err(ErrorFirmaDoc::Interno("cufe"));
    }
    let totales = doc.documento().totales();
    let impuestos = totales
        .impuestos()
        .iter()
        .fold(Decimal::ZERO, |a, t| a.saturating_add(t.valor()));
    let tipo_documento = match &doc {
        DocumentoDominio::Factura(f) => f.tipo().as_code(),
        DocumentoDominio::NotaCredito(_) => "91",
        DocumentoDominio::NotaDebito(_) => "92",
    };
    Ok(Firmado {
        cufe: verificado.as_str().to_owned(),
        xml: firmado.into_xml(),
        tipo_documento,
        moneda: e.solicitud.comun().moneda.as_code(),
        valor_bruto: totales.valor_bruto(),
        base_imponible: totales.base_imponible(),
        valor_impuestos: impuestos,
        valor_total: totales.total_a_pagar(),
    })
}

pub(crate) fn respuesta_repetida(r: fe_store::RespuestaGuardada) -> Response {
    let estado = StatusCode::from_u16(r.estado_http).unwrap_or(StatusCode::OK);
    let mut resp = (estado, r.cuerpo).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(IDEMPOTENT_REPLAYED, HeaderValue::from_static("true"));
    if let Some(id) = r.documento_id
        && let Ok(v) = HeaderValue::from_str(&format!("/v1/documentos/{id}"))
    {
        h.insert(header::LOCATION, v);
    }
    resp
}

fn solicitud(clase: ClaseDocumento, cuerpo: &[u8]) -> Result<Solicitud, ErrorApi> {
    Ok(match clase {
        ClaseDocumento::Factura => Solicitud::Factura(json(cuerpo)?),
        ClaseDocumento::NotaCredito => Solicitud::NotaCredito(json(cuerpo)?),
        ClaseDocumento::NotaDebito => Solicitud::NotaDebito(json(cuerpo)?),
    })
}

/// Placeholder de CUFE para la validación previa de una nota que referencia
/// una factura por id (el real se toma de la base dentro de la transacción).
fn referencia_provisional(
    r: Option<&ReferenciaSolicitud>,
    fecha: time::Date,
) -> Option<ReferenciaFactura> {
    match r? {
        ReferenciaSolicitud::Externa(x) => Some(x.clone()),
        ReferenciaSolicitud::Documento { .. } => Some(ReferenciaFactura {
            numero: "PROVISIONAL1".into(),
            cufe: Cufe::desde_sha384(&[0; 48]),
            fecha,
            tipo: TipoFactura::Venta,
        }),
    }
}

fn ya_transcrita(por: Option<Uuid>) -> ErrorApi {
    ErrorApi::Conflicto(
        "ya_transcrita",
        por.map_or_else(
            || "otra petición ya volvió a transcribir esta factura".into(),
            |id| format!("esta factura ya se volvió a transcribir: /v1/documentos/{id}"),
        ),
    )
}

#[allow(clippy::too_many_arguments)]
async fn emitir(
    s: &Servicios,
    estado: &Estado,
    cliente: &Cliente,
    clase: ClaseDocumento,
    ruta: &str,
    reemplaza: Option<Uuid>,
    headers: &HeaderMap,
    cuerpo: &[u8],
) -> Result<Response, ErrorApi> {
    let llave = llave_idempotencia(headers)?;
    let hash = sha256(&[b"POST ", ruta.as_bytes(), b"\n", cuerpo]);
    // Solo sintaxis y forma del JSON (no depende de la hora ni de secretos).
    let mut sol = solicitud(clase, cuerpo)?;

    // Lecturas por el pool aparte: no compiten con las emisiones en curso.
    let emisor = s
        .lecturas
        .emisor_por_nit(&cliente.nit)
        .await
        .map_err(|e| error_store(e, clase))?
        .ok_or(ErrorApi::Prohibido)?;
    // Idempotencia primero: un reintento de una petición ya atendida recibe
    // su respuesta aunque el firmador o Vault no estén disponibles y aunque
    // el cuerpo ya no valide con la hora actual.
    match s
        .lecturas
        .consultar_idempotencia(emisor.id, &llave, &hash)
        .await
        .map_err(|e| error_store(e, clase))?
    {
        EstadoIdempotencia::Repetida(r) => return Ok(respuesta_repetida(r)),
        EstadoIdempotencia::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
        EstadoIdempotencia::Libre => {}
    }

    let firmador = s
        .firmador
        .clone()
        .ok_or(ErrorApi::NoDisponible("firma no configurada"))?;
    // Modo `carga` (PKI de prueba en memoria): nunca para un emisor en
    // producción.
    if s.firma_de_carga && emisor.ambiente == 1 {
        tracing::error!(nit_emisor = %emisor.nit, "firmador de carga con un emisor de producción");
        return Err(ErrorApi::NoDisponible(
            "firmador de carga: solo para emisores del ambiente de pruebas",
        ));
    }

    // Contingencia: periodo abierto (o forzado por configuración).
    // Volver a transcribir una 03 rechazada no depende del modo actual: usa
    // el periodo de la rechazada y se transmite enseguida.
    let mut periodo = if reemplaza.is_some() {
        None
    } else {
        s.lecturas
            .periodo_abierto(emisor.id)
            .await
            .map_err(|e| error_store(e, clase))?
    };
    // Las notas no tienen esquema de contingencia: se generan cuando se
    // supera el inconveniente (anexo §12.1, pág. 679). Antes de activar: una
    // nota no abre el periodo.
    if clase != ClaseDocumento::Factura
        && (periodo.is_some() || s.contingencia_forzada.contains(&emisor.nit))
    {
        return Err(ErrorApi::Conflicto(
            "nota_en_contingencia",
            "las notas no se emiten en contingencia: reintente después del restablecimiento, \
             con la misma Idempotency-Key"
                .into(),
        ));
    }
    if reemplaza.is_none() && periodo.is_none() && s.contingencia_forzada.contains(&emisor.nit) {
        let (p, nuevo) = s
            .store
            .activar_contingencia(
                emisor.id,
                fe_store::contingencia::OrigenContingencia::Configuracion,
                "configuracion",
                "configuracion",
            )
            .await
            .map_err(|e| match e {
                ErrorStore::SinRangoVigente(_) => {
                    tracing::error!(nit_emisor = %emisor.nit, codigo = "sin_rango_contingencia", "NIT en FE_CONTINGENCIA_NITS sin rango de contingencia vigente: no se emite");
                    ErrorApi::Conflicto(
                        "sin_rango_contingencia",
                        "el emisor está en FE_CONTINGENCIA_NITS, pero no tiene un rango de \
                         contingencia vigente y con números libres: registre el rango o quite \
                         el NIT de la configuración y reinicie fe-api"
                            .into(),
                    )
                }
                e => error_store(e, clase),
            })?;
        if nuevo {
            tracing::warn!(nit_emisor = %emisor.nit, estado = "contingencia_activada", codigo = "configuracion", "modo contingencia tipo 03 activado por configuración");
        }
        periodo = Some(p);
    }
    let en_contingencia = periodo.is_some() || reemplaza.is_some();
    if let Solicitud::Factura(f) = &mut sol {
        match (f.tipo, en_contingencia) {
            (TipoFactura::ContingenciaDian, _) => {
                return Err(ErrorApi::Validacion(
                    "tipo 04: la falla de la DIAN no se declara desde el ERP; el documento se \
                     emite normal y se transmite cuando el servicio vuelve"
                        .into(),
                ));
            }
            (TipoFactura::Talonario, false) => {
                return Err(ErrorApi::Conflicto(
                    "contingencia_inactiva",
                    "tipo 03: el emisor no tiene un periodo de contingencia abierto".into(),
                ));
            }
            (TipoFactura::Exportacion, true) => {
                return Err(ErrorApi::Conflicto(
                    "exportacion_en_contingencia",
                    "en contingencia solo se transcriben facturas de venta (tipo 03); \
                     la exportación espera al restablecimiento"
                        .into(),
                ));
            }
            (_, true) => {
                f.tipo = TipoFactura::Talonario;
                f.notas.push(NOTA_CONTINGENCIA.to_owned());
            }
            (_, false) => {}
        }
    }
    let factura_03 = matches!(&sol, Solicitud::Factura(f) if f.tipo == TipoFactura::Talonario);
    let tercero_emisor: Tercero = serde_json::from_value(emisor.datos.clone()).map_err(|_| {
        tracing::error!(nit_emisor = %emisor.nit, "datos del emisor inválidos en la base");
        ErrorApi::Interno
    })?;
    if tercero_emisor.identificacion.numero() != emisor.nit {
        tracing::error!(nit_emisor = %emisor.nit, "el NIT de los datos del emisor no coincide");
        return Err(ErrorApi::Interno);
    }

    let previo = ahora();
    let hoy = previo.date();
    // Validación previa, sin bloquear nada.
    sol.construir(
        "PROVISIONAL1",
        FechaHora::nueva(previo).map_err(|_| ErrorApi::Interno)?,
        &tercero_emisor,
        referencia_provisional(sol.referencia(), hoy),
    )
    .map_err(|e| ErrorApi::Validacion(e.to_string()))?;
    let adquirente = s
        .pii
        .cifrar_adquirente(emisor.id, sol.comun().adquirente)
        .map_err(|_| ErrorApi::Interno)?;

    let software = s
        .secretos
        .software(&emisor.secretos_ref)
        .await
        .map_err(|e| {
            tracing::error!(nit_emisor = %emisor.nit, error = %e, "secretos del software");
            ErrorApi::NoDisponible("secretos de emisión")
        })?;
    // Clave técnica de los rangos candidatos, precargada: Vault queda fuera
    // de la transacción (y del bloqueo del rango).
    let mut claves_tecnicas = Vec::new();
    if clase == ClaseDocumento::Factura && !factura_03 {
        for r in s
            .lecturas
            .referencias_clave_tecnica(emisor.id, clase, sol.comun().prefijo, hoy)
            .await
            .map_err(|e| error_store(e, clase))?
        {
            let c = s.secretos.clave_tecnica(&r).await.map_err(|e| {
                tracing::error!(nit_emisor = %emisor.nit, error = %e, "clave técnica del rango");
                ErrorApi::NoDisponible("secretos de emisión")
            })?;
            claves_tecnicas.push((r, c));
        }
    }

    // Compartimento: a lo sumo `emisiones` transacciones de emisión abiertas
    // (menos que el pool), para que una firma lenta no agote las conexiones.
    let _turno = tokio::time::timeout(s.espera_emision, Arc::clone(&s.emisiones).acquire_owned())
        .await
        .map_err(|_| {
            tracing::warn!(nit_emisor = %emisor.nit, "emisiones saturadas");
            ErrorApi::NoDisponible("emisiones saturadas; reintente con la misma Idempotency-Key")
        })?
        .map_err(|_| ErrorApi::Interno)?;

    let mut em = match s
        .store
        .iniciar_emision(emisor.id, &llave, &hash, s.vigencia_idempotencia)
        .await
        .map_err(|e| error_store(e, clase))?
    {
        InicioEmision::Nueva(em) => em,
        InicioEmision::Repetida(r) => return Ok(respuesta_repetida(r)),
        InicioEmision::Conflicto => return Err(ErrorApi::ConflictoIdempotencia),
    };

    // El periodo, bloqueado hasta el COMMIT. Si cambió desde la lectura
    // (activado o restablecido en el medio), se pide reintentar: la misma
    // llave volverá a decidir con el estado nuevo.
    let mut previa = None;
    if let Some(id) = reemplaza {
        let p = em
            .transcripcion_previa(id)
            .await
            .map_err(|e| error_store(e, clase))?
            .ok_or(ErrorApi::NoEncontrado)?;
        if p.tipo_documento != TipoFactura::Talonario.as_code()
            || p.estado != EstadoDocumento::Rechazado
        {
            return Err(ErrorApi::Conflicto(
                "no_transcribible",
                format!(
                    "solo se vuelve a transcribir una factura tipo 03 rechazada por la DIAN; \
                     esta es tipo {} y está en estado {}",
                    p.tipo_documento,
                    p.estado.as_str()
                ),
            ));
        }
        if let Some(n) = p.reemplazada_por {
            return Err(ya_transcrita(Some(n)));
        }
        if let Solicitud::Factura(f) = &mut sol {
            f.notas.push(format!(
                "Transcribe la factura de talonario {} del {}.",
                p.talonario_numero,
                p.talonario_emitido_en.to_offset(OFFSET_COLOMBIA).date()
            ));
        }
        previa = Some(p);
    } else {
        let periodo_tx = em
            .bloquear_periodo_abierto()
            .await
            .map_err(|e| error_store(e, clase))?;
        if periodo_tx != periodo.as_ref().map(|p| p.id) {
            return Err(ErrorApi::NoDisponible(
                "el modo de contingencia cambió; reintente con la misma Idempotency-Key",
            ));
        }
    }

    // Antes de bloquear el rango (misma transacción): una sentencia menos
    // con el rango tomado.
    let adquirente_id = em
        .guardar_adquirente(&adquirente)
        .await
        .map_err(|e| error_store(e, clase))?;

    let (referencia, referencia_id) = match sol.referencia() {
        None => (None, None),
        Some(ReferenciaSolicitud::Externa(r)) => (Some(r.clone()), None),
        Some(ReferenciaSolicitud::Documento { documento_id }) => {
            let f = em
                .factura_referenciable(*documento_id)
                .await
                .map_err(|e| error_store(e, clase))?
                .ok_or_else(|| {
                    ErrorApi::Validacion(
                        "la factura referenciada no existe para este emisor".into(),
                    )
                })?;
            if f.estado != EstadoDocumento::Aceptado {
                return Err(ErrorApi::Conflicto(
                    "factura_no_aceptada",
                    format!(
                        "la factura referenciada está en estado {}; una nota solo puede \
                         referenciar una factura aceptada por la DIAN",
                        f.estado.as_str()
                    ),
                ));
            }
            if f.adquirente_huella.as_slice() != adquirente.identificacion_hmac.as_slice() {
                return Err(ErrorApi::Conflicto(
                    "adquirente_distinto",
                    "el adquirente de la nota no es el de la factura referenciada".into(),
                ));
            }
            // RADIAN: una factura aceptada (033 expresa o 034 tácita, no
            // rechazada) ya no admite notas (LGC15 / LGC16, pág. 600; pág.
            // 272, 298 y 300). Con la factura bloqueada (el mismo bloqueo
            // con el que se registran los eventos) y antes de tomar número.
            let eventos = em
                .historial_bloqueado(fe_store::radian::Objetivo::Documento(f.id))
                .await
                .map_err(|e| error_store(e, clase))?;
            if eventos.iter().any(|e| {
                e.estado.vigente()
                    && matches!(
                        e.tipo,
                        fe_domain::radian::TipoEvento::AceptacionExpresa
                            | fe_domain::radian::TipoEvento::AceptacionTacita
                    )
            }) {
                let regla = if clase == ClaseDocumento::NotaCredito {
                    "LGC15"
                } else {
                    "LGC16"
                };
                return Err(ErrorApi::Conflicto(
                    "factura_aceptada_radian",
                    format!(
                        "{regla}: la factura referenciada ya está aceptada (evento 033 o 034); \
                         no admite notas crédito ni débito"
                    ),
                ));
            }
            let cufe = Cufe::try_from(f.cufe.as_str()).map_err(|_| ErrorApi::Interno)?;
            let tipo =
                TipoFactura::try_from(f.tipo_documento.as_str()).map_err(|_| ErrorApi::Interno)?;
            (
                Some(ReferenciaFactura {
                    numero: f.numero,
                    cufe,
                    fecha: f.emitido_en.to_offset(OFFSET_COLOMBIA).date(),
                    tipo,
                }),
                Some(f.id),
            )
        }
    };

    // En contingencia la factura toma el rango de contingencia (cualquiera
    // vigente del emisor: el prefijo pedido es el de la numeración normal).
    let prefijo = if factura_03 {
        None
    } else {
        sol.comun().prefijo
    };
    let numero = em
        .asignar_numero_en(clase, prefijo, hoy, factura_03)
        .await
        .map_err(|e| error_store(e, clase))?;
    // Desde aquí el rango queda bloqueado hasta el COMMIT (sin contar la
    // espera por el bloqueo).
    let t_bloqueo = std::time::Instant::now();
    // La hora de emisión se toma con el número ya asignado (el trigger de
    // `documentos` vuelve a exigir que caiga en la vigencia del rango).
    let instante = ahora();
    let emision = FechaHora::nueva(instante).map_err(|_| ErrorApi::Interno)?;

    let clave =
        match (clase, numero.clave_tecnica_ref.as_deref()) {
            (ClaseDocumento::Factura, Some(r)) => {
                let i = claves_tecnicas.iter().position(|(x, _)| x == r).ok_or(
                    ErrorApi::NoDisponible(
                        "el rango de numeración cambió; reintente con la misma Idempotency-Key",
                    ),
                )?;
                Some(claves_tecnicas.swap_remove(i).1)
            }
            (ClaseDocumento::Factura, None) if factura_03 => None,
            (ClaseDocumento::Factura, None) => return Err(ErrorApi::Interno),
            _ => None,
        };

    let numeracion = (clase == ClaseDocumento::Factura)
        .then(|| {
            Some(Numeracion {
                resolucion: numero.resolucion.clone()?,
                vigencia_desde: numero.vigencia_desde,
                vigencia_hasta: numero.vigencia_hasta,
                prefijo: (!numero.prefijo.is_empty()).then(|| numero.prefijo.clone()),
                desde: u64::try_from(numero.desde).ok()?,
                hasta: u64::try_from(numero.hasta).ok()?,
            })
        })
        .flatten();
    let contexto = ContextoEmision {
        ambiente: if emisor.ambiente == 1 {
            Ambiente::Produccion
        } else {
            Ambiente::Pruebas
        },
        software_id: software.software_id,
        proveedor: tercero_emisor.identificacion.clone(),
        numeracion,
        periodo: sol.periodo(),
    };

    let entrada = Entrada {
        solicitud: sol.clone(),
        numero: numero.numero.clone(),
        emision,
        instante,
        emisor: tercero_emisor,
        referencia,
        contexto,
        clave,
        pin: software.pin,
        firmador,
        talonario: previa
            .as_ref()
            .map(|p| {
                Ok::<_, ErrorApi>(fe_ubl::TalonarioOriginal {
                    numero: p.talonario_numero.clone(),
                    cude: Cufe::try_from(p.talonario_cude.as_str())
                        .map_err(|_| ErrorApi::Interno)?,
                    fecha: p.talonario_emitido_en.to_offset(OFFSET_COLOMBIA).date(),
                })
            })
            .transpose()?,
    };
    let t_fase = std::time::Instant::now();
    let firmado = tokio::task::spawn_blocking(move || generar_y_firmar(entrada))
        .await
        .map_err(|_| ErrorApi::Interno)?
        .map_err(|e| match e {
            ErrorFirmaDoc::Validacion(d) => ErrorApi::Validacion(d),
            ErrorFirmaDoc::Interno(motivo) => {
                tracing::error!(nit_emisor = %emisor.nit, motivo, "no se pudo generar o firmar");
                ErrorApi::Interno
            }
        })?;
    estado.metricas.fase("firma", t_fase.elapsed());
    // La factura de talonario ya se entregó: su transcripción puede corregir
    // datos, no el valor.
    if let Some(p) = &previa
        && (p.moneda != firmado.moneda || p.valor_total != firmado.valor_total)
    {
        return Err(ErrorApi::Conflicto(
            "transcripcion_distinta",
            format!(
                "la factura de talonario {} es por {} {}; la transcripción corregida debe \
                 tener la misma moneda y el mismo total",
                p.talonario_numero,
                p.moneda,
                fe_domain::formato_monto(p.valor_total)
            ),
        ));
    }
    let t_fase = std::time::Instant::now();

    let id = Uuid::new_v4();
    em.registrar_documento(&NuevoDocumento {
        id,
        clase,
        tipo_documento: firmado.tipo_documento.to_owned(),
        numero: numero.clone(),
        cufe: firmado.cufe.clone(),
        estado: EstadoDocumento::Firmado,
        emitido_en: instante,
        moneda: firmado.moneda.to_owned(),
        valor_bruto: firmado.valor_bruto,
        base_imponible: firmado.base_imponible,
        valor_impuestos: firmado.valor_impuestos,
        valor_total: firmado.valor_total,
        adquirente_id,
        referencia_id,
    })
    .await
    .map_err(|e| error_store(e, clase))?;

    let hash_xml = sha256(&[&firmado.xml]);
    let llave_objeto = format!(
        "{}/{:04}/{:02}/{id}/xml-firmado.xml",
        emisor.nit,
        instante.year(),
        u8::from(instante.month())
    );
    // El XML va a la base en esta transacción; el worker lo sube a MinIO
    // después del COMMIT (`fe_store::subidas`). El almacén no participa en
    // la sección con el rango tomado: un MinIO lento o caído no frena ni
    // revierte la emisión, y un COMMIT fallido no deja objetos huérfanos.
    em.registrar_artefacto_pendiente(
        &NuevoArtefacto {
            documento_id: id,
            tipo: TipoArtefacto::XmlFirmado,
            llave_objeto,
            sha256: hash_xml,
            tamano: i64::try_from(firmado.xml.len()).unwrap_or(i64::MAX),
            tipo_contenido: "application/xml".into(),
        },
        &firmado.xml,
    )
    .await
    .map_err(|e| error_store(e, clase))?;
    if let (Some(p), Some(rechazada)) = (&previa, reemplaza) {
        if !em
            .registrar_transcripcion(id, rechazada, p)
            .await
            .map_err(|e| error_store(e, clase))?
        {
            return Err(ya_transcrita(None));
        }
        // Sin `entregar_contingencia`: el adquirente ya tiene la factura de
        // talonario. Recibe la validada cuando la DIAN la acepte.
        em.encolar(id, EventoOutbox::EnviarDian)
            .await
            .map_err(|e| error_store(e, clase))?;
    } else if let Some(p) = &periodo {
        em.registrar_en_contingencia(id, p.id)
            .await
            .map_err(|e| error_store(e, clase))?;
        em.encolar_retenido(id, EventoOutbox::EnviarDian)
            .await
            .map_err(|e| error_store(e, clase))?;
        if factura_03 {
            em.encolar(id, EventoOutbox::EntregarContingencia)
                .await
                .map_err(|e| error_store(e, clase))?;
        }
    } else {
        em.encolar(id, EventoOutbox::EnviarDian)
            .await
            .map_err(|e| error_store(e, clase))?;
    }

    estado.metricas.fase("registro", t_fase.elapsed());
    let t_fase = std::time::Instant::now();

    let emitido_en = instante
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| ErrorApi::Interno)?;
    let cuerpo_resp = serde_json::to_vec(&Creado {
        id,
        clase: clase.as_str(),
        numero: &numero.numero,
        cufe: &firmado.cufe,
        estado: EstadoDocumento::Firmado.as_str(),
        emitido_en,
        enlaces: Enlaces {
            documento: format!("/v1/documentos/{id}"),
            xml: format!("/v1/documentos/{id}/xml"),
            pdf: format!("/v1/documentos/{id}/pdf"),
        },
        contingencia: previa
            .as_ref()
            .map(|p| ContingenciaCreado {
                periodo_id: p.periodo_id,
                transmision: "inmediata",
                reemplaza_id: reemplaza,
            })
            .or_else(|| {
                periodo.as_ref().map(|p| ContingenciaCreado {
                    periodo_id: p.id,
                    transmision: "retenida",
                    reemplaza_id: None,
                })
            }),
    })
    .map_err(|_| ErrorApi::Interno)?;
    em.guardar_respuesta(201, &cuerpo_resp, Some(id))
        .await
        .map_err(|e| error_store(e, clase))?;
    // Auditoría al final: toma la cabeza de la cadena del emisor (que el
    // worker también usa) y la retiene hasta el COMMIT; así la retiene lo
    // menos posible.
    let mut evento = EventoAuditoria::nuevo(emisor.id, "documento.emitido", Some(id))
        .con("clase", clase.as_str())
        .con("numero", numero.numero.clone())
        .con("cufe", firmado.cufe.clone())
        .con("sha256_xml", hex(&hash_xml))
        .con("cliente", cliente.id.clone());
    if let Some(p) = &periodo {
        evento = evento.con("contingencia", p.id.to_string());
    }
    if let (Some(p), Some(rechazada)) = (&previa, reemplaza) {
        evento = evento
            .con("contingencia", p.periodo_id.to_string())
            .con("reemplaza", rechazada.to_string())
            .con("talonario", p.talonario_numero.clone());
        if p.adquirente_huella.as_slice() != adquirente.identificacion_hmac.as_slice() {
            evento = evento.con("adquirente", "corregido");
        }
    }
    em.auditar(&evento)
        .await
        .map_err(|e| error_store(e, clase))?;
    em.confirmar().await.map_err(|e| error_store(e, clase))?;
    estado.metricas.fase("cierre", t_fase.elapsed());
    estado.metricas.bloqueo(clase.as_str(), t_bloqueo.elapsed());

    estado.metricas.emitido(clase.as_str());
    tracing::info!(
        cufe = %firmado.cufe,
        nit_emisor = %emisor.nit,
        estado = EstadoDocumento::Firmado.as_str(),
        clase = clase.as_str(),
        "documento emitido"
    );
    let mut resp = (StatusCode::CREATED, cuerpo_resp).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("/v1/documentos/{id}")) {
        h.insert(header::LOCATION, v);
    }
    Ok(resp)
}

pub(crate) fn servicios(e: &Estado) -> Result<&Servicios, ErrorApi> {
    e.servicios.as_deref().ok_or(ErrorApi::NoDisponible(
        "servicio sin base de datos configurada",
    ))
}

/// `POST /v1/facturas`.
pub async fn crear_factura(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    emitir(
        servicios(&e)?,
        &e,
        &c,
        ClaseDocumento::Factura,
        "/v1/facturas",
        None,
        &h,
        &cuerpo,
    )
    .await
}

/// `POST /v1/documentos/{id}/transcripcion`: vuelve a transcribir una
/// factura tipo 03 rechazada por la DIAN. El cuerpo es el de `/v1/facturas`,
/// ya corregido.
pub async fn volver_a_transcribir(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    emitir(
        servicios(&e)?,
        &e,
        &c,
        ClaseDocumento::Factura,
        &format!("/v1/documentos/{id}/transcripcion"),
        Some(id),
        &h,
        &cuerpo,
    )
    .await
}

/// `POST /v1/notas-credito`.
pub async fn crear_nota_credito(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    emitir(
        servicios(&e)?,
        &e,
        &c,
        ClaseDocumento::NotaCredito,
        "/v1/notas-credito",
        None,
        &h,
        &cuerpo,
    )
    .await
}

/// `POST /v1/notas-debito`.
pub async fn crear_nota_debito(
    State(e): State<Estado>,
    Extension(c): Extension<Cliente>,
    h: HeaderMap,
    cuerpo: Bytes,
) -> Result<Response, ErrorApi> {
    emitir(
        servicios(&e)?,
        &e,
        &c,
        ClaseDocumento::NotaDebito,
        "/v1/notas-debito",
        None,
        &h,
        &cuerpo,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validacion_de_la_llave() {
        let mut h = HeaderMap::new();
        assert_eq!(
            llave_idempotencia(&h),
            Err(ErrorApi::FaltaLlaveIdempotencia)
        );
        h.insert(IDEMPOTENCY_KEY, HeaderValue::from_static("con espacio"));
        assert_eq!(
            llave_idempotencia(&h),
            Err(ErrorApi::LlaveIdempotenciaInvalida)
        );
        h.insert(
            IDEMPOTENCY_KEY,
            HeaderValue::from_str(&"a".repeat(256)).unwrap(),
        );
        assert_eq!(
            llave_idempotencia(&h),
            Err(ErrorApi::LlaveIdempotenciaInvalida)
        );
        h.insert(IDEMPOTENCY_KEY, HeaderValue::from_static("erp-2026-000123"));
        assert_eq!(llave_idempotencia(&h).as_deref(), Ok("erp-2026-000123"));
    }

    #[test]
    fn json_sintaxis_vs_contenido() {
        assert!(matches!(
            json::<crate::solicitudes::SolicitudFactura>(b"{"),
            Err(ErrorApi::JsonInvalido(_))
        ));
        assert!(matches!(
            json::<crate::solicitudes::SolicitudFactura>(b"{\"tipo\":\"99\"}"),
            Err(ErrorApi::Validacion(_))
        ));
    }

    #[test]
    fn hash_hex() {
        assert_eq!(hex(&[0, 0xab]), "00ab");
        assert_ne!(sha256(&[b"a", b"b"]), sha256(&[b"ab", b"c"]));
    }
}
