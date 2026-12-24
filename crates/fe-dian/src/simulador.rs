//! Servidor DIAN **simulado** (feature `simulador`): solo pruebas, CI y
//! `fe-cli test-set --simulado`. Nunca en binarios de producción.
//!
//! Escucha HTTPS en `127.0.0.1` con una CA TLS efímera (generada en memoria;
//! el cliente la fija como única ancla) y responde como el servicio de la
//! DIAN, con la forma de los ejemplos del anexo (§7):
//!
//! 1. verifica el WS-Security del sobre ([`fe_crypto::wss::verificar_sobre`],
//!    con la cadena del certificado) y que `wsa:To` y `wsa:Action`
//!    correspondan; si no, SOAP Fault `a:InvalidSecurity`;
//! 2. abre el ZIP con límites;
//! 3. por cada XML: tamaño (ZA01), ambiente 2 (AC38b), firma XAdES con la CA
//!    de prueba (ZE02, ZD02, ZD04, ZD05, ZD07, FAD09e), CUFE/CUDE recalculado
//!    con [`fe_ubl::verificar_cufe`] (FAD06, CAD06, DAD06), factura
//!    referenciada por las notas aceptada antes (CBG04, DBG04) y documento
//!    ya procesado (regla `90`); la factura tipo 03 (transcripción de la de
//!    talonario expedida en contingencia) exige CUDE (FAD08), el grupo
//!    `AdditionalDocumentReference` con `ID` y `UUID` (FAI01-FAI03, pág.
//!    388-389) y un número del rango de contingencia (FAD05d con la nota 1
//!    de §11.4.1, pág. 662); ninguna otra factura puede usar ese rango;
//! 4. responde `StatusCode` `00` o `99` con `ErrorMessage` y un
//!    `ApplicationResponse` simulado en `XmlBase64Bytes` (lleva una nota
//!    que dice que no es de la DIAN y **no** está firmado).
//!
//! Eventos RADIAN (`SendEventUpdateStatus`, §7.13, pág. 348-352): además
//! de la firma, el CUDE del evento recalculado con el PIN (AAD06, pág.
//! 606), la factura referenciada conocida y válida (AAH07, pág. 611), el
//! orden y los plazos (LGC01-LGC14, pág. 598-600, con
//! [`fe_domain::radian::validar_evento`] sobre el mayor entre el
//! `IssueTime` de cada evento y la hora en que el simulador lo registró:
//! LGC14 cuenta desde la transmisión) y el reenvío de un evento ya
//! registrado (mismo CUDE: `LGC01` "Evento registrado previamente", como
//! la DIAN, en lugar del `90` de los documentos). Las facturas de terceros
//! (con su XML, para `GetXmlByDocumentKey`) y los eventos transmitidos por
//! otros se siembran con [`Simulador::registrar_factura_externa`] y
//! [`Simulador::registrar_evento_externo`]. [`Simulador::fijar_desfase`]
//! adelanta el reloj del simulador (firma XAdES y registro de eventos; no
//! el `Timestamp` WS-Security) para probar plazos.
//!
//! Los escenarios de falla ([`Escenario`]) se cambian en caliente.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use fe_crypto::wss::verificar_sobre;
use fe_crypto::xades::{OpcionesVerificacion, verificar_firma_con};
use fe_crypto::{
    AnclaConfianza, Certificado, ClaveTecnica, ErrorCertificado, ErrorFirma, PinSoftware,
};
use fe_domain::radian::{EventoRegistrado, Plazos, validar_evento};
use fe_ubl::leer::{Limites, Nodo, leer, leer_con};
use fe_ubl::{SecretoCufe, verificar_cufe};
use secrecy::{ExposeSecret as _, SecretString};
use time::OffsetDateTime;

use crate::anexo::{MAX_XML_BYTES, Metodo};
use crate::zip::{LimitesZip, desempaquetar};

/// Ruta del servicio simulado.
pub const RUTA: &str = "/WcfDianCustomerServices.svc";

/// Rango de numeración que entrega `GetNumberingRange`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangoSimulado {
    /// `ResolutionNumber`.
    pub resolucion: String,
    /// `Prefix`.
    pub prefijo: String,
    /// `FromNumber`.
    pub desde: u64,
    /// `ToNumber`.
    pub hasta: u64,
    /// `ValidDateFrom` (`AAAA-MM-DD`).
    pub vigencia_desde: String,
    /// `ValidDateTo` (`AAAA-MM-DD`).
    pub vigencia_hasta: String,
}

/// Configuración del simulador. Sin `Debug` (lleva secretos de prueba).
pub struct ConfigSimulador {
    /// Clave técnica del rango (verifica el CUFE y la entrega
    /// `GetNumberingRange`).
    pub clave_tecnica_rango: SecretString,
    /// PIN del software (verifica el CUDE).
    pub pin: SecretString,
    /// TestSetId esperado.
    pub test_set_id: SecretString,
    /// SoftwareID esperado en `GetNumberingRange`.
    pub software_id: SecretString,
    /// NIT del facturador (sin DV).
    pub nit: String,
    /// Confianza para la firma XAdES y el certificado del sobre.
    pub ancla: AnclaConfianza,
    /// Rango de numeración.
    pub rango: RangoSimulado,
    /// Rango de numeración de **contingencia** (facturas tipo 03, anexo
    /// §11.4.1 nota 1, pág. 662). Sin él, toda factura 03 se rechaza.
    pub rango_contingencia: Option<RangoSimulado>,
    /// Si es `Some`, el TLS **exige** certificado de cliente y solo acepta
    /// este (prueba del TLS mutuo opcional del cliente).
    pub certificado_cliente: Option<Certificado>,
}

/// Escenarios de falla. Los contadores se consumen solicitud a solicitud.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Escenario {
    /// Las próximas N solicitudes reciben HTTP 503 (sin procesarlas).
    pub fallos_503: u32,
    /// Las próximas N solicitudes tardan [`Escenario::espera_timeout`]
    /// (más que el timeout del cliente).
    pub timeouts: u32,
    /// Si las solicitudes con timeout se procesan igual (la DIAN recibió
    /// el documento pero la respuesta no llegó).
    pub procesar_en_timeout: bool,
    /// Espera de las solicitudes con timeout.
    pub espera_timeout: Duration,
    /// Retraso de todas las respuestas (servicio lento).
    pub retraso: Duration,
    /// Todas las solicitudes reciben un SOAP Fault.
    pub soap_fault: bool,
    /// Rechaza todos los documentos con esta regla (código, texto).
    pub regla_forzada: Option<(String, String)>,
    /// `GetStatusZip` responde "en proceso" N veces por ZIP.
    pub consultas_en_proceso: u32,
    /// Las próximas N consultas `GetStatus` responden 90 aunque el
    /// documento exista (lote todavía en cola en la DIAN).
    pub get_status_no_encontrado: u32,
}

/// Error al iniciar el simulador.
#[derive(Debug, thiserror::Error)]
#[error("simulador: {0}")]
pub struct ErrorSimulador(String);

fn e<E: std::fmt::Display>(x: E) -> ErrorSimulador {
    ErrorSimulador(x.to_string())
}

#[derive(Debug, Clone)]
struct Guardada {
    valido: bool,
    codigo: &'static str,
    descripcion: String,
    mensaje: String,
    errores: Vec<String>,
    clave: String,
    archivo: String,
    application_response: Vec<u8>,
    xml: Vec<u8>,
    es_factura: bool,
}

#[derive(Debug)]
struct ZipSimulado {
    claves: Vec<String>,
    pendientes: u32,
}

struct Estado {
    config: ConfigSimulador,
    url: String,
    escenario: Mutex<Escenario>,
    documentos: Mutex<HashMap<String, Guardada>>,
    zips: Mutex<HashMap<String, ZipSimulado>>,
    /// Eventos registrados por CUFE de la factura.
    eventos: Mutex<HashMap<String, Vec<EventoRegistrado>>>,
    conteo: Mutex<HashMap<&'static str, u64>>,
    total: AtomicU64,
    secuencia: AtomicU64,
    en_curso: AtomicU64,
    max_en_curso: AtomicU64,
    /// Desfase del reloj (segundos) para plazos y firmas.
    desfase: AtomicI64,
}

impl Estado {
    fn ahora(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::seconds(self.desfase.load(Ordering::SeqCst))
    }
}

fn bloquear<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Servidor DIAN simulado en ejecución. Se detiene al soltarlo.
pub struct Simulador {
    estado: Arc<Estado>,
    ca_tls: Certificado,
    tarea: tokio::task::JoinHandle<()>,
}

impl Drop for Simulador {
    fn drop(&mut self) {
        self.tarea.abort();
    }
}

impl Simulador {
    /// Inicia el simulador en `127.0.0.1` (puerto libre).
    ///
    /// # Errors
    /// [`ErrorSimulador`] si no se pueden generar los certificados TLS o
    /// abrir el puerto.
    pub async fn iniciar(config: ConfigSimulador) -> Result<Self, ErrorSimulador> {
        let (ca_tls, servidor) = tls(config.certificado_cliente.as_ref())?;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(e)?;
        let puerto = listener.local_addr().map_err(e)?.port();
        let estado = Arc::new(Estado {
            config,
            url: format!("https://127.0.0.1:{puerto}{RUTA}"),
            escenario: Mutex::new(Escenario::default()),
            documentos: Mutex::new(HashMap::new()),
            zips: Mutex::new(HashMap::new()),
            eventos: Mutex::new(HashMap::new()),
            conteo: Mutex::new(HashMap::new()),
            total: AtomicU64::new(0),
            secuencia: AtomicU64::new(1),
            en_curso: AtomicU64::new(0),
            max_en_curso: AtomicU64::new(0),
            desfase: AtomicI64::new(0),
        });
        let app = axum::Router::new()
            .route(RUTA, axum::routing::post(atender))
            .layer(DefaultBodyLimit::max(80 * 1024 * 1024))
            .with_state(Arc::clone(&estado));
        let aceptador = tokio_rustls::TlsAcceptor::from(Arc::new(servidor));
        let tarea = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let aceptador = aceptador.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(tls) = aceptador.accept(tcp).await else {
                        return;
                    };
                    let servicio = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), servicio)
                        .await;
                });
            }
        });
        Ok(Self {
            estado,
            ca_tls,
            tarea,
        })
    }

    /// URL del servicio (`https://127.0.0.1:<puerto>/WcfDianCustomerServices.svc`).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.estado.url
    }

    /// CA TLS efímera del simulador (el ancla que debe fijar el cliente).
    #[must_use]
    pub fn ca_tls(&self) -> &Certificado {
        &self.ca_tls
    }

    /// Cambia el escenario.
    pub fn fijar_escenario(&self, escenario: Escenario) {
        *bloquear(&self.estado.escenario) = escenario;
    }

    /// Solicitudes recibidas (todas, incluidas las rechazadas con 503).
    #[must_use]
    pub fn solicitudes(&self) -> u64 {
        self.estado.total.load(Ordering::SeqCst)
    }

    /// Solicitudes procesadas de un método.
    #[must_use]
    pub fn conteo(&self, metodo: Metodo) -> u64 {
        bloquear(&self.estado.conteo)
            .get(metodo.nombre())
            .copied()
            .unwrap_or(0)
    }

    /// Máximo de solicitudes atendidas a la vez (para probar el semáforo
    /// del cliente).
    #[must_use]
    pub fn max_simultaneas(&self) -> u64 {
        self.estado.max_en_curso.load(Ordering::SeqCst)
    }

    /// Adelanta (o atrasa) el reloj del simulador: verificación XAdES y
    /// hora de registro de los eventos.
    pub fn fijar_desfase(&self, desfase: time::Duration) {
        self.estado
            .desfase
            .store(desfase.whole_seconds(), Ordering::SeqCst);
    }

    /// Siembra una factura de un tercero como validada por la DIAN (para
    /// los eventos del buzón, `GetStatus` y `GetXmlByDocumentKey` de
    /// documentos recibidos). `xml` es la factura tal como la tiene la
    /// DIAN.
    pub fn registrar_factura_externa(&self, cufe: &str, numero: &str, xml: &[u8]) {
        let g = Guardada {
            valido: true,
            codigo: "00",
            descripcion: "Procesado Correctamente.".into(),
            mensaje: format!("La Factura electrónica {numero}, ha sido autorizada."),
            errores: vec![],
            clave: cufe.to_owned(),
            archivo: String::new(),
            application_response: vec![],
            xml: xml.to_vec(),
            es_factura: true,
        };
        guardar_con_ar(
            &self.estado,
            g,
            vec![],
            numero,
            self.estado.config.nit.as_str(),
        );
    }

    /// Registra un evento transmitido por otro (p. ej. el acuse y el recibo
    /// que el adquirente de una factura propia envió a la DIAN).
    ///
    /// # Errors
    /// Si el XML no es un evento legible.
    pub fn registrar_evento_externo(&self, xml: &[u8]) -> Result<(), String> {
        let ev = fe_ubl::evento::leer_evento(xml).map_err(|e| e.to_string())?;
        bloquear(&self.estado.eventos)
            .entry(ev.cufe_referencia.clone())
            .or_default()
            .push(EventoRegistrado {
                tipo: ev.tipo,
                instante: ev.emision.max(self.estado.ahora()),
            });
        Ok(())
    }

    /// Códigos de los eventos registrados para una factura.
    #[must_use]
    pub fn eventos_de(&self, cufe: &str) -> Vec<&'static str> {
        bloquear(&self.estado.eventos)
            .get(cufe)
            .map(|v| v.iter().map(|e| e.tipo.codigo()).collect())
            .unwrap_or_default()
    }

    /// Documentos aceptados (`00`).
    #[must_use]
    pub fn aceptados(&self) -> usize {
        bloquear(&self.estado.documentos)
            .values()
            .filter(|d| d.valido)
            .count()
    }
}

/// CA efímera (ECDSA P-256) y certificado del servidor para 127.0.0.1.
fn tls(
    cliente: Option<&Certificado>,
) -> Result<(Certificado, rustls::ServerConfig), ErrorSimulador> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        PKCS_ECDSA_P256_SHA256, SanType,
    };
    let llave_ca = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(e)?;
    let mut p_ca = CertificateParams::new(Vec::<String>::new()).map_err(e)?;
    p_ca.distinguished_name
        .push(DnType::CommonName, "SIMULADOR DIAN - CA TLS DE PRUEBAS");
    p_ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p_ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let c_ca = p_ca.self_signed(&llave_ca).map_err(e)?;
    let emisor = Issuer::new(p_ca, llave_ca);
    let llave = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(e)?;
    let mut p = CertificateParams::new(vec!["localhost".to_owned()]).map_err(e)?;
    p.subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    p.distinguished_name
        .push(DnType::CommonName, "simulador-dian.local");
    let c = p.signed_by(&llave, &emisor).map_err(e)?;
    let proveedor = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let llave_der = rustls::pki_types::PrivateKeyDer::Pkcs8(llave.serialize_der().into());
    let algoritmos = proveedor.signature_verification_algorithms;
    let base = rustls::ServerConfig::builder_with_provider(proveedor)
        .with_safe_default_protocol_versions()
        .map_err(e)?;
    let base = match cliente {
        Some(c) => base.with_client_cert_verifier(Arc::new(ExigeCertificado {
            esperado: c.der().to_vec(),
            algoritmos,
        })),
        None => base.with_no_client_auth(),
    };
    let servidor = base
        .with_single_cert(vec![c.der().clone()], llave_der)
        .map_err(e)?;
    Ok((Certificado::desde_der(c_ca.der()).map_err(e)?, servidor))
}

/// Verificador del simulador: exige certificado de cliente, acepta solo el
/// configurado y verifica la firma del handshake.
#[derive(Debug)]
struct ExigeCertificado {
    esperado: Vec<u8>,
    algoritmos: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::server::danger::ClientCertVerifier for ExigeCertificado {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.esperado.as_slice() {
            Ok(rustls::server::danger::ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "certificado de cliente no esperado".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algoritmos)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algoritmos)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algoritmos.supported_schemes()
    }
}

fn xesc(t: &str) -> String {
    t.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

const NS_DIAN_RESPONSE: &str = "http://schemas.datacontract.org/2004/07/DianResponse";
const NS_UPLOAD: &str = "http://schemas.datacontract.org/2004/07/UploadDocumentResponse";

/// Sobre de respuesta como los del anexo (pág. 327, 332, 336, ...).
fn sobre(metodo: Metodo, ns_b: &str, contenido: &str) -> String {
    let ahora = OffsetDateTime::now_utc();
    let m = metodo.nombre();
    format!(
        concat!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">"#,
            r#"<s:Header><a:Action s:mustUnderstand="1">{accion}</a:Action>"#,
            r#"<o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">"#,
            r#"<u:Timestamp u:Id="_0"><u:Created>{c}</u:Created><u:Expires>{x}</u:Expires></u:Timestamp></o:Security></s:Header>"#,
            r#"<s:Body><{m}Response xmlns="http://wcf.dian.colombia"><{m}Result xmlns:b="{ns}" xmlns:i="http://www.w3.org/2001/XMLSchema-instance">"#,
            "{contenido}</{m}Result></{m}Response></s:Body></s:Envelope>"
        ),
        accion = metodo.accion_respuesta(),
        c = utc(ahora),
        x = utc(ahora + time::Duration::minutes(5)),
        m = m,
        ns = ns_b,
        contenido = contenido
    )
}

fn dian_response(g: &Guardada) -> String {
    let errores: String = g
        .errores
        .iter()
        .map(|t| format!("<c:string>{}</c:string>", xesc(t)))
        .collect();
    format!(
        concat!(
            r#"<b:ErrorMessage xmlns:c="http://schemas.microsoft.com/2003/10/Serialization/Arrays">{}</b:ErrorMessage>"#,
            "<b:IsValid>{}</b:IsValid><b:StatusCode>{}</b:StatusCode>",
            "<b:StatusDescription>{}</b:StatusDescription><b:StatusMessage>{}</b:StatusMessage>",
            r#"<b:XmlBase64Bytes>{}</b:XmlBase64Bytes><b:XmlBytes i:nil="true"/>"#,
            "<b:XmlDocumentKey>{}</b:XmlDocumentKey><b:XmlFileName>{}</b:XmlFileName>"
        ),
        errores,
        g.valido,
        g.codigo,
        xesc(&g.descripcion),
        xesc(&g.mensaje),
        B64.encode(&g.application_response),
        xesc(&g.clave),
        xesc(&g.archivo)
    )
}

fn no_encontrado(clave: &str) -> Guardada {
    Guardada {
        valido: false,
        codigo: "90",
        descripcion: "TrackId no encontrado".into(),
        mensaje: String::new(),
        errores: vec![],
        clave: clave.to_owned(),
        archivo: String::new(),
        application_response: vec![],
        xml: vec![],
        es_factura: false,
    }
}

fn fault(codigo: &str, sub: &str, razon: &str) -> Response {
    let x = format!(
        concat!(
            r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">"#,
            r#"<s:Header><a:Action s:mustUnderstand="1">http://www.w3.org/2005/08/addressing/soap/fault</a:Action></s:Header>"#,
            r#"<s:Body><s:Fault><s:Code><s:Value>{}</s:Value><s:Subcode><s:Value xmlns:a="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">{}</s:Value></s:Subcode></s:Code>"#,
            r#"<s:Reason><s:Text xml:lang="es-CO">{}</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#
        ),
        codigo,
        sub,
        xesc(razon)
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")],
        x,
    )
        .into_response()
}

fn ok(x: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/soap+xml; charset=utf-8")],
        x,
    )
        .into_response()
}

fn hijo<'a>(n: &'a Nodo, nombre: &str) -> Option<&'a Nodo> {
    n.hijos.iter().find(|h| h.nombre == nombre)
}

fn parametro(metodo: &Nodo, nombre: &str) -> String {
    hijo(metodo, nombre)
        .map(|h| h.texto.clone())
        .unwrap_or_default()
}

/// Cuenta una solicitud en curso mientras vive.
struct EnCurso<'a>(&'a Estado);

impl<'a> EnCurso<'a> {
    fn nuevo(e: &'a Estado) -> Self {
        let n = e.en_curso.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        e.max_en_curso.fetch_max(n, Ordering::SeqCst);
        Self(e)
    }
}

impl Drop for EnCurso<'_> {
    fn drop(&mut self) {
        self.0.en_curso.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn atender(State(estado): State<Arc<Estado>>, headers: HeaderMap, cuerpo: Bytes) -> Response {
    estado.total.fetch_add(1, Ordering::SeqCst);
    let _en_curso = EnCurso::nuevo(&estado);
    // Escenario: se consumen los contadores de esta solicitud.
    let (esc_503, timeout, esc) = {
        let mut g = bloquear(&estado.escenario);
        let esc_503 = g.fallos_503 > 0;
        if esc_503 {
            g.fallos_503 -= 1;
        }
        let timeout = !esc_503 && g.timeouts > 0;
        if timeout {
            g.timeouts -= 1;
        }
        (esc_503, timeout, g.clone())
    };
    if esc_503 {
        return (StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable").into_response();
    }
    if timeout && !esc.procesar_en_timeout {
        tokio::time::sleep(esc.espera_timeout).await;
        return (StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable").into_response();
    }
    let tipo = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !tipo.starts_with("application/soap+xml") {
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "SOAP 1.2").into_response();
    }
    let respuesta = procesar(&estado, &cuerpo, &esc);
    if timeout {
        tokio::time::sleep(esc.espera_timeout).await;
    }
    if !esc.retraso.is_zero() {
        tokio::time::sleep(esc.retraso).await;
    }
    respuesta
}

fn procesar(estado: &Estado, cuerpo: &[u8], esc: &Escenario) -> Response {
    let ahora = OffsetDateTime::now_utc();
    let verificado = match verificar_sobre(cuerpo, ahora, Some(&estado.config.ancla)) {
        Ok(v) => v,
        Err(_) => {
            return fault(
                "s:Sender",
                "a:InvalidSecurity",
                "An error occurred when verifying security for the message.",
            );
        }
    };
    if verificado.para != estado.url {
        return fault(
            "s:Sender",
            "a:DestinationUnreachable",
            "wsa:To no corresponde",
        );
    }
    let Ok(texto) = std::str::from_utf8(cuerpo) else {
        return fault("s:Sender", "a:InvalidMessage", "UTF-8");
    };
    let limites = Limites {
        max_bytes: 80 * 1024 * 1024,
        ..Limites::default()
    };
    let Ok(raiz) = leer_con(texto, &limites) else {
        return fault("s:Sender", "a:InvalidMessage", "XML ilegible");
    };
    let accion = hijo(&raiz, "Header")
        .and_then(|h| hijo(h, "Action"))
        .map(|a| a.texto.clone())
        .unwrap_or_default();
    let Some(llamada) = hijo(&raiz, "Body").and_then(|b| b.hijos.first()) else {
        return fault("s:Sender", "a:InvalidMessage", "soap:Body vacío");
    };
    let Some(metodo) = Metodo::desde_nombre(&llamada.nombre) else {
        return fault("s:Sender", "a:ActionNotSupported", "método desconocido");
    };
    if accion != metodo.accion() {
        return fault(
            "s:Sender",
            "a:ActionMismatch",
            "wsa:Action no corresponde al cuerpo",
        );
    }
    *bloquear(&estado.conteo).entry(metodo.nombre()).or_insert(0) += 1;
    if esc.soap_fault {
        return fault(
            "s:Receiver",
            "a:InternalServiceFault",
            "Error interno del servicio simulado.",
        );
    }
    match metodo {
        Metodo::SendBillSync | Metodo::SendEventUpdateStatus => {
            let g = match abrir_zip(&parametro(llamada, "contentFile"), 1) {
                Ok(mut docs) => match docs.pop() {
                    Some((n, x)) => {
                        validar(estado, &n, x, esc, metodo == Metodo::SendEventUpdateStatus)
                    }
                    None => rechazo_zip("ZIP vacío"),
                },
                Err(m) => rechazo_zip(m),
            };
            ok(sobre(metodo, NS_DIAN_RESPONSE, &dian_response(&g)))
        }
        Metodo::SendBillAsync | Metodo::SendTestSetAsync => {
            if metodo == Metodo::SendTestSetAsync
                && parametro(llamada, "testSetId") != estado.config.test_set_id.expose_secret()
            {
                return ok(sobre(
                    metodo,
                    NS_UPLOAD,
                    &lote_error("", "TestSetId no válido para este software."),
                ));
            }
            let docs = match abrir_zip(&parametro(llamada, "contentFile"), 50) {
                Ok(d) => d,
                Err(m) => {
                    return ok(sobre(
                        metodo,
                        NS_UPLOAD,
                        &lote_error(&parametro(llamada, "fileName"), m),
                    ));
                }
            };
            let mut claves = Vec::new();
            for (n, x) in docs {
                let g = validar(estado, &n, x, esc, false);
                claves.push(g.clave.clone());
            }
            let sec = estado.secuencia.fetch_add(1, Ordering::SeqCst);
            let zip_key = format!("00000000-5100-4000-8000-{sec:012x}");
            bloquear(&estado.zips).insert(
                zip_key.clone(),
                ZipSimulado {
                    claves,
                    pendientes: esc.consultas_en_proceso,
                },
            );
            let contenido =
                format!(r#"<b:ErrorMessageList i:nil="true"/><b:ZipKey>{zip_key}</b:ZipKey>"#);
            ok(sobre(metodo, NS_UPLOAD, &contenido))
        }
        Metodo::GetStatus => {
            let t = parametro(llamada, "trackId");
            let ocultar = {
                let mut e = bloquear(&estado.escenario);
                let o = e.get_status_no_encontrado > 0;
                if o {
                    e.get_status_no_encontrado -= 1;
                }
                o
            };
            let g = if ocultar {
                no_encontrado(&t)
            } else {
                bloquear(&estado.documentos)
                    .get(&t)
                    .cloned()
                    .unwrap_or_else(|| no_encontrado(&t))
            };
            ok(sobre(metodo, NS_DIAN_RESPONSE, &dian_response(&g)))
        }
        Metodo::GetStatusZip => {
            let t = parametro(llamada, "trackId");
            let claves = {
                let mut zips = bloquear(&estado.zips);
                match zips.get_mut(&t) {
                    None => None,
                    Some(z) if z.pendientes > 0 => {
                        z.pendientes -= 1;
                        Some(None)
                    }
                    Some(z) => Some(Some(z.claves.clone())),
                }
            };
            let contenido = match claves {
                None => format!(
                    "<b:DianResponse>{}</b:DianResponse>",
                    dian_response(&no_encontrado(&t))
                ),
                Some(None) => {
                    let g = Guardada {
                        codigo: "98",
                        descripcion: "En proceso de validación".into(),
                        ..no_encontrado(&t)
                    };
                    let mut x = dian_response(&g);
                    // Sin XmlDocumentKey mientras procesa.
                    x = x.replace(
                        &format!("<b:XmlDocumentKey>{}</b:XmlDocumentKey>", xesc(&t)),
                        r#"<b:XmlDocumentKey i:nil="true"/>"#,
                    );
                    format!("<b:DianResponse>{x}</b:DianResponse>")
                }
                Some(Some(claves)) => {
                    let docs = bloquear(&estado.documentos);
                    claves
                        .iter()
                        .map(|c| {
                            let g = docs.get(c).cloned().unwrap_or_else(|| no_encontrado(c));
                            format!("<b:DianResponse>{}</b:DianResponse>", dian_response(&g))
                        })
                        .collect()
                }
            };
            ok(sobre(metodo, NS_DIAN_RESPONSE, &contenido))
        }
        Metodo::GetXmlByDocumentKey => {
            let t = parametro(llamada, "trackId");
            let doc = bloquear(&estado.documentos).get(&t).map(|g| g.xml.clone());
            let contenido = match doc {
                Some(x) => format!(
                    "<b:Code>100</b:Code><b:Message>El XML para el trackId: {} fue encontrado</b:Message><b:XmlBytesBase64>{}</b:XmlBytesBase64>",
                    xesc(&t),
                    B64.encode(x)
                ),
                None => r#"<b:Code>205</b:Code><b:Message>XML no encontrado</b:Message><b:XmlBytesBase64 i:nil="true"/>"#.to_owned(),
            };
            ok(sobre(
                metodo,
                "http://schemas.datacontract.org/2004/07/EventResponse",
                &contenido,
            ))
        }
        Metodo::GetNumberingRange => {
            let c = &estado.config;
            let contenido = if parametro(llamada, "accountCode") != c.nit {
                format!(
                    "<b:OperationCode>301</b:OperationCode><b:OperationDescription>No fue encontrado ningún rango de numeración para el NIT: {}.</b:OperationDescription>",
                    xesc(&parametro(llamada, "accountCode"))
                )
            } else if parametro(llamada, "softwareCode") != c.software_id.expose_secret() {
                "<b:OperationCode>302</b:OperationCode><b:OperationDescription>No registra prefijos asociados al código de software.</b:OperationDescription>".to_owned()
            } else {
                let r = &c.rango;
                format!(
                    concat!(
                        "<b:OperationCode>100</b:OperationCode><b:OperationDescription>Acción completada OK.</b:OperationDescription>",
                        r#"<b:ResponseList xmlns:c="http://schemas.datacontract.org/2004/07/NumberRangeResponse"><c:NumberRangeResponse>"#,
                        "<c:ResolutionNumber>{}</c:ResolutionNumber><c:ResolutionDate>{}</c:ResolutionDate><c:Prefix>{}</c:Prefix>",
                        "<c:FromNumber>{}</c:FromNumber><c:ToNumber>{}</c:ToNumber><c:ValidDateFrom>{}</c:ValidDateFrom>",
                        "<c:ValidDateTo>{}</c:ValidDateTo><c:TechnicalKey>{}</c:TechnicalKey>",
                        "</c:NumberRangeResponse></b:ResponseList>"
                    ),
                    xesc(&r.resolucion),
                    xesc(&r.vigencia_desde),
                    xesc(&r.prefijo),
                    r.desde,
                    r.hasta,
                    xesc(&r.vigencia_desde),
                    xesc(&r.vigencia_hasta),
                    xesc(c.clave_tecnica_rango.expose_secret())
                )
            };
            ok(sobre(
                metodo,
                "http://schemas.datacontract.org/2004/07/NumberRangeResponseList",
                &contenido,
            ))
        }
    }
}

fn lote_error(archivo: &str, mensaje: &str) -> String {
    format!(
        "<b:ErrorMessageList><b:XmlParamsResponseTrackId><b:processedMessage>{}</b:processedMessage><b:xmlFileName>{}</b:xmlFileName></b:XmlParamsResponseTrackId></b:ErrorMessageList><b:ZipKey i:nil=\"true\"/>",
        xesc(mensaje),
        xesc(archivo)
    )
}

fn abrir_zip(b64: &str, max: usize) -> Result<Vec<(String, Vec<u8>)>, &'static str> {
    let datos = B64
        .decode(b64.trim().as_bytes())
        .map_err(|_| "contentFile no es Base64")?;
    let l = LimitesZip {
        max_entradas: max,
        max_bytes_entrada: MAX_XML_BYTES.saturating_add(1),
        ..LimitesZip::default()
    };
    desempaquetar(&datos, &l).map_err(|_| "Archivo ZIP vacío, corrupto o con demasiados documentos")
}

fn rechazo_zip(m: &str) -> Guardada {
    Guardada {
        valido: false,
        codigo: "99",
        descripcion: "Validación contiene errores en campos mandatorios.".into(),
        mensaje: m.to_owned(),
        errores: vec![format!("Regla: ZB01, Rechazo: {m}")],
        ..no_encontrado("")
    }
}

fn regla_firma(e: &ErrorFirma) -> (&'static str, &'static str) {
    match e {
        ErrorFirma::Certificado(ErrorCertificado::NoVigente { .. }) => (
            "ZD02",
            "Certificado de la Firma con data de validez inválida",
        ),
        ErrorFirma::Certificado(ErrorCertificado::Revocado { .. }) => {
            ("ZD04", "Certificado de la Firma revocado")
        }
        ErrorFirma::Certificado(ErrorCertificado::CadenaNoConfiable) => (
            "ZD05",
            "Cadena de confianza del certificado digital es incorrecta",
        ),
        ErrorFirma::Certificado(ErrorCertificado::UsoDeLlave) => (
            "ZD07",
            "El certificado no contiene los atributos para realizar la firma digital con no repudio.",
        ),
        ErrorFirma::Certificado(_) => (
            "ZD06",
            "La cadena de confianza no se puede verificar o se encuentra revocada.",
        ),
        ErrorFirma::ValorFirma | ErrorFirma::Digest(_) => ("ZE02", "Valor de la Firma inválido"),
        ErrorFirma::FechaEmisionDistinta => (
            "FAD09e",
            "Fecha de emisión de la factura es diferente a la fecha de firma",
        ),
        _ => ("ZE01", "Certificado de la Firma con estándar inválido"),
    }
}

/// Valida un documento y guarda el resultado.
fn validar(estado: &Estado, nombre: &str, xml: Vec<u8>, esc: &Escenario, evento: bool) -> Guardada {
    let mut errores: Vec<String> = Vec::new();
    let mut rechazo =
        |regla: &str, texto: &str| errores.push(format!("Regla: {regla}, Rechazo: {texto}"));
    let archivo = nombre.trim_end_matches(".xml").to_owned();
    if xml.len() > MAX_XML_BYTES {
        rechazo(
            "ZA01",
            "Tamaño del mensaje superior al límite establecido [Máximo: 500 KB]",
        );
    }
    let texto = std::str::from_utf8(&xml).unwrap_or_default();
    let raiz = leer(texto).ok();
    let Some(raiz) = raiz else {
        rechazo("ZB01", "Fallo en el esquema XML del archivo");
        return guardar(
            estado,
            Guardada {
                archivo,
                xml,
                ..rechazo_zip("XML ilegible")
            },
            errores,
        );
    };
    let clave = raiz.texto_en(&["UUID"]).unwrap_or_default().to_owned();
    let numero = raiz.texto_en(&["ID"]).unwrap_or_default().to_owned();
    let (pref, nombre_doc) = match raiz.nombre.as_str() {
        "Invoice" => ("FA", "La Factura electrónica"),
        "CreditNote" => ("CA", "La Nota Crédito"),
        "DebitNote" => ("DA", "La Nota Débito"),
        "ApplicationResponse" if evento => ("AA", "El evento"),
        _ => ("ZB", "El documento"),
    };
    if pref == "ZB" {
        rechazo("ZB01", "Tipo de documento no admitido por este método");
    }
    if raiz.texto_en(&["ProfileExecutionID"]) != Some("2") {
        rechazo(
            "AC38b",
            "Documento fue enviado para el ambiente errado (producción o pruebas)",
        );
    }
    if let Err(e) = verificar_firma_con(
        &xml,
        &estado.config.ancla,
        &OpcionesVerificacion::en(estado.ahora()),
    ) {
        let (r, t) = regla_firma(&e);
        rechazo(r, t);
    }
    if !evento && pref != "ZB" {
        let cufe = match raiz.ruta(&["UUID"]).and_then(|u| u.atributo("schemeName")) {
            Some("CUFE-SHA384") => ClaveTecnica::desde_secreto(&estado.config.clave_tecnica_rango)
                .ok()
                .and_then(|c| verificar_cufe(texto, SecretoCufe::ClaveTecnica(&c)).ok()),
            _ => PinSoftware::desde_secreto(&estado.config.pin)
                .ok()
                .and_then(|p| verificar_cufe(texto, SecretoCufe::Pin(&p)).ok()),
        };
        if cufe.is_none() {
            rechazo(
                &format!("{pref}D06"),
                "Valor del CUFE no está calculado correctamente.",
            );
        }
        if pref == "FA" {
            for (r, t) in reglas_contingencia(&estado.config, &raiz, &numero) {
                rechazo(r, t);
            }
        }
        let referida = raiz
            .ruta(&["BillingReference", "InvoiceDocumentReference", "UUID"])
            .map(|u| u.texto.clone());
        if let Some(r) = referida {
            let ok = bloquear(&estado.documentos)
                .get(&r)
                .is_some_and(|g| g.valido && g.es_factura);
            if !ok {
                let regla = if pref == "CA" { "CBG04" } else { "DBG04" };
                rechazo(
                    regla,
                    "El CUFE de la factura referenciada no existe o no fue aceptada",
                );
            }
        }
    }
    let mut evento_leido = None;
    if evento && pref == "AA" {
        match PinSoftware::desde_secreto(&estado.config.pin)
            .ok()
            .map(|p| fe_ubl::evento::verificar_cude_evento(&xml, &p))
        {
            Some(Ok(ev)) => evento_leido = Some(ev),
            Some(Err(fe_ubl::ErrorVerificacion::NoCoincide { .. })) | None => {
                rechazo("AAD06", "El valor UUID no está correctamente calculado");
            }
            Some(Err(_)) => rechazo("AAH03", "Evento ilegible o código de evento inválido"),
        }
        if let Some(ev) = &evento_leido {
            let conocida = bloquear(&estado.documentos)
                .get(&ev.cufe_referencia)
                .is_some_and(|g| g.valido && g.es_factura);
            if !conocida {
                rechazo(
                    "AAH07",
                    "Este UUID no existe en la base de datos de la DIAN",
                );
            } else if !bloquear(&estado.documentos)
                .get(&clave)
                .is_some_and(|g| g.valido)
            {
                let historial = bloquear(&estado.eventos)
                    .get(&ev.cufe_referencia)
                    .cloned()
                    .unwrap_or_default();
                if let Err(x) = validar_evento(&historial, ev.tipo, ev.emision, &Plazos::default())
                {
                    rechazo(x.regla(), &x.to_string());
                }
            }
        }
    }
    if bloquear(&estado.documentos)
        .get(&clave)
        .is_some_and(|g| g.valido)
    {
        if evento {
            // Reenvío de un evento ya registrado (págs. 349 y 598).
            rechazo("LGC01", "Evento registrado previamente");
        } else {
            rechazo("90", "Documento procesado anteriormente.");
        }
    }
    if let Some((r, t)) = &esc.regla_forzada {
        rechazo(r, t);
    }
    let valido = errores.is_empty();
    let mensaje = if valido {
        format!("{nombre_doc} {numero}, ha sido autorizada.")
    } else {
        String::new()
    };
    let g = Guardada {
        valido,
        codigo: if valido { "00" } else { "99" },
        descripcion: if valido {
            "Procesado Correctamente.".into()
        } else {
            "Validación contiene errores en campos mandatorios.".into()
        },
        mensaje,
        errores: vec![],
        clave: clave.clone(),
        archivo,
        application_response: vec![],
        xml,
        es_factura: pref == "FA",
    };
    let g = guardar_con_ar(estado, g, errores, &numero, estado.config.nit.as_str());
    if let (true, Some(ev)) = (g.valido, evento_leido) {
        bloquear(&estado.eventos)
            .entry(ev.cufe_referencia)
            .or_default()
            .push(EventoRegistrado {
                tipo: ev.tipo,
                instante: ev.emision.max(estado.ahora()),
            });
    }
    g
}

/// `true` si `numero` es prefijo + consecutivo dentro de `r`.
fn en_rango(r: &RangoSimulado, numero: &str) -> bool {
    numero
        .strip_prefix(r.prefijo.as_str())
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u64>().ok())
        .is_some_and(|n| (r.desde..=r.hasta).contains(&n))
}

/// Reglas del tipo 03 y de la numeración de contingencia (ver el módulo).
fn reglas_contingencia(
    config: &ConfigSimulador,
    raiz: &Nodo,
    numero: &str,
) -> Vec<(&'static str, &'static str)> {
    let mut v = Vec::new();
    let es_03 = raiz.texto_en(&["InvoiceTypeCode"]) == Some("03");
    let en_contingencia = config
        .rango_contingencia
        .as_ref()
        .is_some_and(|r| en_rango(r, numero));
    if !es_03 {
        if en_contingencia {
            v.push((
                "FAD05d",
                "Número de factura no está contenido en el rango de numeración autorizado (numeración de contingencia solo para el tipo 03)",
            ));
        }
        return v;
    }
    if raiz.ruta(&["UUID"]).and_then(|u| u.atributo("schemeName")) != Some("CUDE-SHA384") {
        v.push((
            "FAD08",
            "No fue utilizado o informado el algoritmo permitido: la factura tipo 03 usa CUDE-SHA384",
        ));
    }
    if !en_contingencia {
        v.push((
            "FAD05d",
            "Número de factura no está contenido en el rango de numeración de contingencia autorizado",
        ));
    }
    match raiz.ruta(&["AdditionalDocumentReference"]) {
        None => v.push((
            "FAI01",
            "Factura tipo 03 y el grupo /Invoice/cac:AdditionalDocumentReference no está informado",
        )),
        Some(adr) => {
            if adr.texto_en(&["ID"]).is_none_or(str::is_empty) {
                v.push(("FAI02", "ID de Documento de referencia no relacionado"));
            }
            if adr.texto_en(&["UUID"]).is_none_or(str::is_empty) {
                v.push((
                    "FAI03",
                    "No fue informado el CUFE o CUDE del documento referenciado",
                ));
            }
        }
    }
    v
}

fn guardar(estado: &Estado, g: Guardada, errores: Vec<String>) -> Guardada {
    guardar_con_ar(estado, g, errores, "", estado.config.nit.as_str())
}

/// Arma el `ApplicationResponse` simulado y guarda el resultado (si el
/// documento ya estaba aceptado, conserva el original).
fn guardar_con_ar(
    estado: &Estado,
    mut g: Guardada,
    errores: Vec<String>,
    numero: &str,
    nit: &str,
) -> Guardada {
    let ahora = OffsetDateTime::now_utc()
        .to_offset(time::UtcOffset::from_hms(-5, 0, 0).unwrap_or(time::UtcOffset::UTC));
    let lineas: String = errores
        .iter()
        .enumerate()
        .map(|(i, t)| {
            format!(
                "<cac:LineResponse><cac:LineReference><cbc:LineID>{}</cbc:LineID></cac:LineReference><cac:Response><cbc:ResponseCode>{}</cbc:ResponseCode><cbc:Description>{}</cbc:Description></cac:Response></cac:LineResponse>",
                i + 1,
                xesc(&crate::respuesta::MensajeRegla::analizar(t).regla.unwrap_or_default()),
                xesc(t)
            )
        })
        .collect();
    let sec = estado.secuencia.fetch_add(1, Ordering::SeqCst);
    let hora = format!(
        "{:02}:{:02}:{:02}-05:00",
        ahora.hour(),
        ahora.minute(),
        ahora.second()
    );
    g.application_response = format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="no"?>"#,
            r#"<ApplicationResponse xmlns="urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2" "#,
            r#"xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2" "#,
            r#"xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">"#,
            "<cbc:UBLVersionID>UBL 2.1</cbc:UBLVersionID><cbc:CustomizationID>1</cbc:CustomizationID>",
            "<cbc:ProfileID>DIAN 2.1</cbc:ProfileID><cbc:ProfileExecutionID>2</cbc:ProfileExecutionID>",
            "<cbc:ID>{sec}</cbc:ID><cbc:IssueDate>{fecha}</cbc:IssueDate><cbc:IssueTime>{hora}</cbc:IssueTime>",
            "<cbc:Note>SIMULADOR: respuesta simulada, no emitida por la DIAN y sin firma.</cbc:Note>",
            "<cac:SenderParty><cac:PartyTaxScheme><cbc:RegistrationName>Unidad Especial Dirección de Impuestos y Aduanas Nacionales</cbc:RegistrationName><cbc:CompanyID>800197268</cbc:CompanyID></cac:PartyTaxScheme></cac:SenderParty>",
            "<cac:ReceiverParty><cac:PartyTaxScheme><cbc:CompanyID>{nit}</cbc:CompanyID></cac:PartyTaxScheme></cac:ReceiverParty>",
            "<cac:DocumentResponse><cac:Response><cbc:ResponseCode>{codigo}</cbc:ResponseCode><cbc:Description>{desc}</cbc:Description></cac:Response>",
            "<cac:DocumentReference><cbc:ID>{numero}</cbc:ID><cbc:UUID>{clave}</cbc:UUID></cac:DocumentReference>{lineas}</cac:DocumentResponse></ApplicationResponse>"
        ),
        sec = sec,
        fecha = fe_crypto::texto_fecha(ahora.date()),
        hora = hora,
        nit = xesc(nit),
        codigo = if errores.is_empty() { "02" } else { "04" },
        desc = if errores.is_empty() { "Documento validado por la DIAN (simulado)" } else { "Documento rechazado por la DIAN (simulado)" },
        numero = xesc(numero),
        clave = xesc(&g.clave),
        lineas = lineas
    )
    .into_bytes();
    g.valido = errores.is_empty() && g.valido;
    g.errores = errores;
    if !g.clave.is_empty() {
        let mut docs = bloquear(&estado.documentos);
        let previo_valido = docs.get(&g.clave).is_some_and(|p| p.valido);
        if !previo_valido {
            docs.insert(g.clave.clone(), g.clone());
        }
    }
    g
}
