//! Firma XAdES-EPES *enveloped* de los documentos UBL de la DIAN y su
//! verificación.
//!
//! # Fuentes (anexo técnico 1.9, Resolución 000165 de 2023)
//!
//! | Dato | Valor | Página |
//! | --- | --- | --- |
//! | Formato | XMLDSig *enveloped* + XAdES-EPES (ETSI TS 101 903 v1.3.2 / v1.4.1) | 641 (§10.5.2) |
//! | Ubicación | `/*/ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent/ds:Signature` (la segunda extensión) | 639, 642 (§10.8), 306 (DC01) |
//! | C14N de `SignedInfo` | `http://www.w3.org/TR/2001/REC-xml-c14n-20010315` (inclusiva, sin comentarios) | 642 (§10.7), 306 (DC03) |
//! | Firma | `xmldsig-more#rsa-sha256` (o `rsa-sha384`, `rsa-sha512`; `rsa-sha1` rechazado) | 641 (§10.6), 650 (Regla-3) |
//! | Digest de referencias | `xmlenc#sha256` (o `xmldsig-more#sha384`, `xmlenc#sha512`; SHA-1 rechazado) | 643, 651 (Regla-4) |
//! | Referencias | 3: documento (`URI=""` + `enveloped-signature`), `KeyInfo` (`#…-keyinfo`), `SignedProperties` (`Type=…#SignedProperties`, `#…-signedprops`) | 307-309 (DC05-DC15), 642-643 |
//! | `KeyInfo` | `X509Data/X509Certificate` del firmante (DC19, `1..1`) | 310, 643-644 |
//! | `SigningCertificate` | un `xades:Cert` (`CertDigest` + `IssuerSerial`) por **cada** certificado de la cadena: firmante, subordinada y raíz | 311-317 (DC25-DC46), 641 |
//! | Política | `Identifier` = `https://facturaelectronica.dian.gov.co/politicadefirma/v2/politicadefirmav2.pdf`; `SigPolicyHash` con `xmlenc#sha256` | 645 (§10.10), 317-319 (DC47-DC53) |
//! | `SigningTime` | `xsd:dateTime`, hora legal colombiana; no posterior a la hora del sistema (DC24) | 311, 623, 645 |
//! | `SignerRole` | `ClaimedRole` = `supplier` (facturador) o `third party` (proveedor tecnológico) | 646 (§10.12), 319-320, 631 (DC56) |
//! | Certificado | vigente y no revocado al firmar; `SigningTime` dentro de su validez; usos *digitalSignature* + *nonRepudiation* | 642 (§10.9), 647-649, 633 (ZD02-ZD07) |
//! | Fecha | `cbc:IssueDate` = fecha de la firma (FAD09e, CAD09e) | 384, 467 |
//! | Rechazo | ZE02 "Valor de la Firma inválido" | 634 |
//!
//! El anexo no publica el valor de `SigPolicyHash`: se calculó sobre el PDF
//! servido en la URL de la política v2 (SHA-256 =
//! [`POLITICA_HASH_SHA256`]) y coincide con el de los ejemplos firmados de la
//! caja de herramientas (`Ejemplificaciones/XMLs de ejemplo`).
//!
//! # Cómo se firma (sin volver a serializar)
//!
//! El generador de `fe-ubl` ya emite el documento en forma canónica (C14N
//! 1.0): atributos ordenados, comillas dobles, escapes canónicos, elementos
//! vacíos como `<a></a>`, sin espacios entre elementos. Así:
//!
//! 1. el digest del documento (transformación *enveloped*) es el SHA-256 de
//!    los bytes desde la raíz ([`ModoDigest::BytesCanonicos`]); para
//!    documentos de otro origen, [`ModoDigest::Canonizar`] aplica la C14N
//!    general de [`crate::c14n`];
//! 2. `SignedProperties`, `KeyInfo` y `SignedInfo` se escriben ya canónicos;
//!    su forma canónica como subárbol **añade en la etiqueta de apertura los
//!    espacios de nombres heredados** de la raíz (`xmlns`, `cac`, `cbc`, `ds`,
//!    `ext`, `sts`, `xades`, `xades141`), que es lo que exige la C14N
//!    inclusiva y el error clásico de las firmas DIAN;
//! 3. el `ds:Signature` se inserta en la ranura con un *splice* de bytes.
//!
//! **Después de firmar nada puede tocar el XML.**

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use quick_xml::Reader;
use quick_xml::events::Event;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use time::{Date, OffsetDateTime, UtcOffset};

use crate::c14n::{Documento, ErrorXml, Modo, escapar_atributo, escapar_texto};
use crate::firmador::{AlgoritmoFirma, ErrorFirmador, Signer};
use crate::x509::{AnclaConfianza, Certificado, ErrorCertificado};

/// XML-DSig.
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XAdES 1.3.2.
pub const NS_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
/// Extensiones UBL.
pub const NS_EXT: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2";
/// `cbc`.
pub const NS_CBC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";
/// C14N 1.0 inclusiva sin comentarios.
pub const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
/// Transformación *enveloped-signature*.
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// `ds:Reference/@Type` de `SignedProperties`.
pub const TIPO_SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
/// SHA-256 (`ds:DigestMethod`).
pub const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
/// SHA-384 (`ds:DigestMethod`).
pub const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
/// SHA-512 (`ds:DigestMethod`).
pub const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
/// Identificador de la política de firma DIAN v2 (anexo §10.10, pág. 645).
pub const POLITICA_URL: &str =
    "https://facturaelectronica.dian.gov.co/politicadefirma/v2/politicadefirmav2.pdf";
/// Identificador histórico que traen 21 de los ejemplos de la caja
/// (`.../v1/politicadefirmav2.pdf`, con el mismo hash del PDF v2). Se acepta
/// al verificar; al firmar se usa [`POLITICA_URL`].
pub const POLITICA_URL_HISTORICA: &str =
    "https://facturaelectronica.dian.gov.co/politicadefirma/v1/politicadefirmav2.pdf";
/// SHA-256 (Base64) del PDF de la política v2.
pub const POLITICA_HASH_SHA256: &str = "dMoMvtcG5aIzgYo0tIsSQeVJBDnUnfSOfBpxXrmor0Y=";
/// SHA-384 (Base64) del PDF de la política v2 (lo usan 8 ejemplos de la caja).
pub const POLITICA_HASH_SHA384: &str =
    "EQC0kiWPaAME6IsEZ7WuaTWJ97Zmf6hIO69rMCVURmQxBB9ebgLrjhL5BArQ0a0l";
/// SHA-512 (Base64) del PDF de la política v2.
pub const POLITICA_HASH_SHA512: &str =
    "Zcjw1Z9nGQn2j6NyGx8kAaLbOfJGd/fJxRTCeirlqAg7zRG27piJkJOpflGu7XACpMj9hC6dVMcCyzqHxxPZeQ==";

/// Error de firma o de verificación. Nunca incluye contenido del documento
/// ni material de llaves.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorFirma {
    /// XML mal formado o inseguro.
    #[error(transparent)]
    Xml(#[from] ErrorXml),
    /// La posición no es una ranura `ext:ExtensionContent` vacía.
    #[error("la posición de la firma no es un ext:ExtensionContent vacío")]
    Ranura,
    /// Error del firmador.
    #[error(transparent)]
    Firmador(#[from] ErrorFirmador),
    /// Error del certificado o de su cadena.
    #[error(transparent)]
    Certificado(#[from] ErrorCertificado),
    /// Falta un elemento o sobra uno (ZE01).
    #[error("estructura XAdES inválida: {0}")]
    Estructura(&'static str),
    /// Algoritmo no admitido por la política (C14N, firma o digest).
    #[error("algoritmo no admitido: {0}")]
    Algoritmo(&'static str),
    /// Una referencia no apunta a lo que debe (URI, `Type`, transformaciones).
    #[error("referencia inválida: {0}")]
    Referencia(&'static str),
    /// Un digest no coincide.
    #[error("el digest de la referencia {0} no coincide")]
    Digest(&'static str),
    /// `SignatureValue` no verifica (ZE02).
    #[error("valor de la firma inválido")]
    ValorFirma,
    /// `SigningCertificate` no corresponde al certificado de `KeyInfo`.
    #[error("SigningCertificate no corresponde al certificado del firmante")]
    CertificadoNoCoincide,
    /// Política de firma distinta de la DIAN v2.
    #[error("política de firma distinta de la DIAN v2")]
    Politica,
    /// `ClaimedRole` distinto de `supplier` o `third party` (DC56).
    #[error("rol del firmante inválido")]
    Rol,
    /// `SigningTime` posterior al instante de verificación (DC24).
    #[error("la fecha de firma es posterior a la hora del sistema")]
    FechaFirmaFutura,
    /// `SigningTime` fuera de la validez del certificado (§10.14).
    #[error("la fecha de firma está fuera de la validez del certificado")]
    FechaFueraDeVigencia,
    /// `cbc:IssueDate` distinta de la fecha de la firma (FAD09e / CAD09e).
    #[error("IssueDate es diferente a la fecha de firma")]
    FechaEmisionDistinta,
    /// Base64 inválido.
    #[error("Base64 inválido")]
    Base64,
    /// Falló la tarea del pool bloqueante.
    #[error("la tarea de firma se interrumpió")]
    Tarea,
}

/// `xades:ClaimedRole` (§10.12, pág. 646).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RolFirmante {
    /// `supplier`: firma el propio facturador (software propio).
    #[default]
    Facturador,
    /// `third party`: firma un proveedor tecnológico.
    Tercero,
}

impl RolFirmante {
    /// Texto de `ClaimedRole`.
    #[must_use]
    pub const fn texto(self) -> &'static str {
        match self {
            Self::Facturador => "supplier",
            Self::Tercero => "third party",
        }
    }
}

/// Cómo se calcula el digest del documento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModoDigest {
    /// C14N general del documento (seguro para cualquier entrada).
    #[default]
    Canonizar,
    /// SHA-256 de los bytes desde la raíz: **solo** para XML ya canónico
    /// (el de `fe-ubl`, que lo garantiza y lo prueba).
    BytesCanonicos,
}

/// Opciones de la firma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcionesFirma {
    /// Instante de la firma (`SigningTime`, se escribe en `-05:00`).
    pub instante: OffsetDateTime,
    /// `ClaimedRole`.
    pub rol: RolFirmante,
    /// Base de los `Id` (`xmldsig-<uuid>`); `None` = UUID v4 aleatorio.
    pub id: Option<String>,
    /// Cálculo del digest del documento.
    pub modo: ModoDigest,
}

impl OpcionesFirma {
    /// Opciones con el instante dado, rol facturador e `Id` aleatorio.
    #[must_use]
    pub fn en(instante: OffsetDateTime) -> Self {
        Self {
            instante,
            rol: RolFirmante::Facturador,
            id: None,
            modo: ModoDigest::Canonizar,
        }
    }
}

/// Hora legal colombiana.
fn bogota() -> UtcOffset {
    UtcOffset::from_hms(-5, 0, 0).unwrap_or(UtcOffset::UTC)
}

/// `SigningTime`: `AAAA-MM-DDTHH:MM:SS.mmm-05:00`.
#[must_use]
pub fn texto_signing_time(instante: OffsetDateTime) -> String {
    let t = instante.to_offset(bogota());
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}-05:00",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

fn uuid_v4() -> Result<String, ErrorFirma> {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| ErrorFirmador::Operacion)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// Espacios de nombres en alcance en la ranura y el nombre local/ns del
/// elemento abierto en la posición.
struct Ranura {
    ambito: Vec<(String, String)>,
}

/// Lee `xml[..pos]` y devuelve los espacios de nombres en alcance; exige que
/// el elemento abierto en `pos` sea `ext:ExtensionContent` y que siga su
/// etiqueta de cierre (ranura vacía).
fn analizar_ranura(xml: &[u8], pos: usize) -> Result<Ranura, ErrorFirma> {
    let cabeza = xml.get(..pos).ok_or(ErrorFirma::Ranura)?;
    let resto = xml.get(pos..).ok_or(ErrorFirma::Ranura)?;
    let cabeza = std::str::from_utf8(cabeza).map_err(|_| ErrorFirma::Ranura)?;
    let mut r = Reader::from_str(cabeza);
    r.config_mut().check_end_names = true;
    // (qname, declaraciones) por nivel.
    let mut pila: Vec<(String, Vec<(String, String)>)> = Vec::new();
    while usize::try_from(r.buffer_position()).unwrap_or(usize::MAX) < pos {
        match r.read_event().map_err(|_| ErrorFirma::Ranura)? {
            Event::Start(e) => {
                let mut decl = Vec::new();
                for a in e.attributes() {
                    let a = a.map_err(|_| ErrorFirma::Ranura)?;
                    let k: &str = a.key.as_ref();
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .map_err(|_| ErrorFirma::Ranura)?
                        .into_owned();
                    if k == "xmlns" {
                        decl.push((String::new(), v));
                    } else if let Some(p) = k.strip_prefix("xmlns:") {
                        decl.push((p.to_owned(), v));
                    }
                }
                let q = e.name().as_ref().to_owned();
                pila.push((q, decl));
            }
            Event::End(_) => {
                pila.pop().ok_or(ErrorFirma::Ranura)?;
            }
            Event::DocType(_) => return Err(ErrorFirma::Xml(ErrorXml::Doctype)),
            Event::Eof => break,
            _ => {}
        }
    }
    let (q, _) = pila.last().ok_or(ErrorFirma::Ranura)?;
    let cierre = format!("</{q}>");
    if !resto.starts_with(cierre.as_bytes()) || !cabeza.ends_with('>') {
        return Err(ErrorFirma::Ranura);
    }
    let mut ambito: Vec<(String, String)> = Vec::new();
    for (_, decl) in &pila {
        for (p, u) in decl {
            if let Some(x) = ambito.iter_mut().find(|(k, _)| k == p) {
                x.1.clone_from(u);
            } else {
                ambito.push((p.clone(), u.clone()));
            }
        }
    }
    let (prefijo, local) = q.split_once(':').unwrap_or(("", q.as_str()));
    let ns = ambito
        .iter()
        .find(|(p, _)| p == prefijo)
        .map(|(_, u)| u.as_str());
    if local != "ExtensionContent" || ns != Some(NS_EXT) {
        return Err(ErrorFirma::Ranura);
    }
    Ok(Ranura { ambito })
}

/// Escritor de fragmentos canónicos.
struct Frag(Vec<u8>);

impl Frag {
    fn abrir(&mut self, q: &str, attrs: &[(&str, &str)]) {
        self.abrir_ns(q, &[], attrs);
    }

    /// Etiqueta de apertura con declaraciones (ya ordenadas) y atributos sin
    /// espacio de nombres (se ordenan aquí).
    fn abrir_ns(&mut self, q: &str, ns: &[(String, String)], attrs: &[(&str, &str)]) {
        let o = &mut self.0;
        o.push(b'<');
        o.extend_from_slice(q.as_bytes());
        for (p, u) in ns {
            if p.is_empty() {
                o.extend_from_slice(b" xmlns=\"");
            } else {
                o.extend_from_slice(b" xmlns:");
                o.extend_from_slice(p.as_bytes());
                o.extend_from_slice(b"=\"");
            }
            escapar_atributo(u, o);
            o.push(b'"');
        }
        let mut a: Vec<&(&str, &str)> = attrs.iter().collect();
        a.sort_by_key(|(k, _)| *k);
        for (k, v) in a {
            o.push(b' ');
            o.extend_from_slice(k.as_bytes());
            o.extend_from_slice(b"=\"");
            escapar_atributo(v, o);
            o.push(b'"');
        }
        o.push(b'>');
    }

    fn cerrar(&mut self, q: &str) {
        self.0.extend_from_slice(b"</");
        self.0.extend_from_slice(q.as_bytes());
        self.0.push(b'>');
    }

    fn hoja(&mut self, q: &str, attrs: &[(&str, &str)], texto: &str) {
        self.abrir(q, attrs);
        escapar_texto(texto, &mut self.0);
        self.cerrar(q);
    }

    fn vacio(&mut self, q: &str, attrs: &[(&str, &str)]) {
        self.abrir(q, attrs);
        self.cerrar(q);
    }

    fn crudo(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
}

/// Elemento `q` con `Id` en dos formas: la del documento y la canónica como
/// subárbol (con los espacios de nombres en alcance).
fn dos_formas(
    q: &str,
    id: &str,
    ambito: &[(String, String)],
    interior: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut doc = Frag(Vec::with_capacity(interior.len() + 64));
    doc.abrir(q, &[("Id", id)]);
    doc.crudo(interior);
    doc.cerrar(q);
    let mut can = Frag(Vec::with_capacity(interior.len() + 512));
    can.abrir_ns(q, ambito, &[("Id", id)]);
    can.crudo(interior);
    can.cerrar(q);
    (doc.0, can.0)
}

fn b64_sha256(b: &[u8]) -> String {
    B64.encode(Sha256::digest(b))
}

/// Inicio del elemento raíz (tras la declaración XML, PI y comentarios).
fn inicio_raiz(xml: &[u8]) -> Result<usize, ErrorFirma> {
    let s = std::str::from_utf8(xml).map_err(|_| ErrorXml::Codificacion)?;
    let mut r = Reader::from_str(s);
    loop {
        let antes = usize::try_from(r.buffer_position()).unwrap_or(usize::MAX);
        match r
            .read_event()
            .map_err(|_| ErrorXml::MalFormado("sintaxis"))?
        {
            Event::Start(_) | Event::Empty(_) => return Ok(antes),
            Event::DocType(_) => return Err(ErrorXml::Doctype.into()),
            Event::Eof => return Err(ErrorXml::MalFormado("sin elemento raíz").into()),
            _ => {}
        }
    }
}

/// Firma un documento UBL insertando el `ds:Signature` en `posicion` (la
/// ranura `ext:ExtensionContent` vacía; ver `fe_ubl::XmlGenerado::posicion_firma`).
///
/// Si `fecha_emision` es `Some`, exige que la fecha de la firma en `-05:00`
/// sea esa (FAD09e). Exige que el certificado del firmante esté vigente en
/// `opciones.instante`.
///
/// # Errors
/// [`ErrorFirma`].
#[allow(clippy::too_many_lines)]
pub fn firmar_enveloped(
    xml: &[u8],
    posicion: usize,
    fecha_emision: Option<Date>,
    firmador: &dyn Signer,
    opciones: &OpcionesFirma,
) -> Result<Vec<u8>, ErrorFirma> {
    let ranura = analizar_ranura(xml, posicion)?;
    let instante = opciones.instante.to_offset(bogota());
    if fecha_emision.is_some_and(|f| f != instante.date()) {
        return Err(ErrorFirma::FechaEmisionDistinta);
    }
    let cadena = firmador.cadena();
    let firmante = cadena.firmante();
    if !firmante.vigente_en(instante) {
        return Err(ErrorCertificado::NoVigente {
            serial: firmante.serial().to_owned(),
        }
        .into());
    }
    let alg = firmador.algoritmo();

    // Digest del documento (transformación enveloped).
    let digest_doc = match opciones.modo {
        ModoDigest::BytesCanonicos => {
            let inicio = inicio_raiz(xml)?;
            let cuerpo = xml.get(inicio..).ok_or(ErrorFirma::Ranura)?;
            let fin = cuerpo
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(0, |p| p.saturating_add(1));
            b64_sha256(cuerpo.get(..fin).unwrap_or_default())
        }
        ModoDigest::Canonizar => {
            let doc = Documento::leer(xml)?;
            b64_sha256(&doc.canonizar_documento(&Modo::Inclusiva, None))
        }
    };

    // Espacios de nombres: ds y xades se declaran en ds:Signature solo si
    // no están ya en alcance (los generados por fe-ubl los traen en la raíz).
    let mut ambito: Vec<(String, String)> = ranura
        .ambito
        .into_iter()
        .filter(|(p, u)| !(p.is_empty() && u.is_empty()))
        .collect();
    let mut propias: Vec<(String, String)> = Vec::new();
    for (p, u) in [("ds", NS_DS), ("xades", NS_XADES)] {
        let actual = ambito.iter().find(|(k, _)| k == p).map(|(_, v)| v.as_str());
        if actual != Some(u) {
            propias.push((p.to_owned(), u.to_owned()));
            ambito.retain(|(k, _)| k != p);
            ambito.push((p.to_owned(), u.to_owned()));
        }
    }
    ambito.sort();
    propias.sort();

    let base = match &opciones.id {
        Some(id) => id.clone(),
        None => format!("xmldsig-{}", uuid_v4()?),
    };
    let id_ref0 = format!("{base}-ref0");
    let id_keyinfo = format!("{base}-keyinfo");
    let id_props = format!("{base}-signedprops");
    let id_valor = format!("{base}-sigvalue");

    // KeyInfo.
    let mut ki = Frag(Vec::with_capacity(2048));
    ki.abrir("ds:X509Data", &[]);
    ki.hoja("ds:X509Certificate", &[], &firmante.base64());
    ki.cerrar("ds:X509Data");
    let (keyinfo_doc, keyinfo_can) = dos_formas("ds:KeyInfo", &id_keyinfo, &ambito, &ki.0);

    // SignedProperties.
    let mut sp = Frag(Vec::with_capacity(4096));
    sp.abrir("xades:SignedSignatureProperties", &[]);
    sp.hoja("xades:SigningTime", &[], &texto_signing_time(instante));
    sp.abrir("xades:SigningCertificate", &[]);
    for c in cadena.certificados() {
        sp.abrir("xades:Cert", &[]);
        sp.abrir("xades:CertDigest", &[]);
        sp.vacio("ds:DigestMethod", &[("Algorithm", DIGEST_SHA256)]);
        sp.hoja("ds:DigestValue", &[], &B64.encode(c.digest_sha256()));
        sp.cerrar("xades:CertDigest");
        sp.abrir("xades:IssuerSerial", &[]);
        sp.hoja("ds:X509IssuerName", &[], c.emisor());
        sp.hoja("ds:X509SerialNumber", &[], c.serial());
        sp.cerrar("xades:IssuerSerial");
        sp.cerrar("xades:Cert");
    }
    sp.cerrar("xades:SigningCertificate");
    sp.abrir("xades:SignaturePolicyIdentifier", &[]);
    sp.abrir("xades:SignaturePolicyId", &[]);
    sp.abrir("xades:SigPolicyId", &[]);
    sp.hoja("xades:Identifier", &[], POLITICA_URL);
    sp.cerrar("xades:SigPolicyId");
    sp.abrir("xades:SigPolicyHash", &[]);
    sp.vacio("ds:DigestMethod", &[("Algorithm", DIGEST_SHA256)]);
    sp.hoja("ds:DigestValue", &[], POLITICA_HASH_SHA256);
    sp.cerrar("xades:SigPolicyHash");
    sp.cerrar("xades:SignaturePolicyId");
    sp.cerrar("xades:SignaturePolicyIdentifier");
    sp.abrir("xades:SignerRole", &[]);
    sp.abrir("xades:ClaimedRoles", &[]);
    sp.hoja("xades:ClaimedRole", &[], opciones.rol.texto());
    sp.cerrar("xades:ClaimedRoles");
    sp.cerrar("xades:SignerRole");
    sp.cerrar("xades:SignedSignatureProperties");
    let (props_doc, props_can) = dos_formas("xades:SignedProperties", &id_props, &ambito, &sp.0);

    // SignedInfo.
    let uri_keyinfo = format!("#{id_keyinfo}");
    let uri_props = format!("#{id_props}");
    let mut si = Frag(Vec::with_capacity(1536));
    si.vacio("ds:CanonicalizationMethod", &[("Algorithm", C14N)]);
    si.vacio("ds:SignatureMethod", &[("Algorithm", alg.uri())]);
    si.abrir("ds:Reference", &[("Id", &id_ref0), ("URI", "")]);
    si.abrir("ds:Transforms", &[]);
    si.vacio("ds:Transform", &[("Algorithm", ENVELOPED)]);
    si.cerrar("ds:Transforms");
    si.vacio("ds:DigestMethod", &[("Algorithm", DIGEST_SHA256)]);
    si.hoja("ds:DigestValue", &[], &digest_doc);
    si.cerrar("ds:Reference");
    si.abrir("ds:Reference", &[("URI", &uri_keyinfo)]);
    si.vacio("ds:DigestMethod", &[("Algorithm", DIGEST_SHA256)]);
    si.hoja("ds:DigestValue", &[], &b64_sha256(&keyinfo_can));
    si.cerrar("ds:Reference");
    si.abrir(
        "ds:Reference",
        &[("Type", TIPO_SIGNED_PROPERTIES), ("URI", &uri_props)],
    );
    si.vacio("ds:DigestMethod", &[("Algorithm", DIGEST_SHA256)]);
    si.hoja("ds:DigestValue", &[], &b64_sha256(&props_can));
    si.cerrar("ds:Reference");
    let mut si_can = Frag(Vec::with_capacity(si.0.len() + 512));
    si_can.abrir_ns("ds:SignedInfo", &ambito, &[]);
    si_can.crudo(&si.0);
    si_can.cerrar("ds:SignedInfo");

    // La operación con la llave.
    let firma = firmador.firmar(&si_can.0)?;
    // La firma debe verificar con el certificado que va en KeyInfo: detecta
    // una llave que no corresponde (rotación en Vault Transit, HSM o
    // PKCS#11 mal configurado) antes de enviar un documento que la DIAN
    // rechazaría (ZE02).
    if !firmante.verificar_rsa(firmador.algoritmo(), &si_can.0, &firma)? {
        return Err(ErrorFirma::ValorFirma);
    }

    // ds:Signature.
    let mut sig = Frag(Vec::with_capacity(
        si.0.len() + keyinfo_doc.len() + props_doc.len() + firma.len() * 2 + 512,
    ));
    sig.abrir_ns("ds:Signature", &propias, &[("Id", &base)]);
    sig.abrir("ds:SignedInfo", &[]);
    sig.crudo(&si.0);
    sig.cerrar("ds:SignedInfo");
    sig.hoja(
        "ds:SignatureValue",
        &[("Id", &id_valor)],
        &B64.encode(&firma),
    );
    sig.crudo(&keyinfo_doc);
    sig.abrir("ds:Object", &[]);
    let destino = format!("#{base}");
    sig.abrir("xades:QualifyingProperties", &[("Target", &destino)]);
    sig.crudo(&props_doc);
    sig.cerrar("xades:QualifyingProperties");
    sig.cerrar("ds:Object");
    sig.cerrar("ds:Signature");

    let mut salida = Vec::with_capacity(xml.len() + sig.0.len());
    salida.extend_from_slice(xml.get(..posicion).ok_or(ErrorFirma::Ranura)?);
    salida.extend_from_slice(&sig.0);
    salida.extend_from_slice(xml.get(posicion..).ok_or(ErrorFirma::Ranura)?);
    Ok(salida)
}

/// [`firmar_enveloped`] en el pool bloqueante de `tokio` (CPU + firmador
/// bloqueante).
///
/// # Errors
/// [`ErrorFirma`]; [`ErrorFirma::Tarea`] si la tarea se cancela.
pub async fn firmar_async(
    xml: Vec<u8>,
    posicion: usize,
    fecha_emision: Option<Date>,
    firmador: Arc<dyn Signer>,
    opciones: OpcionesFirma,
) -> Result<Vec<u8>, ErrorFirma> {
    tokio::task::spawn_blocking(move || {
        firmar_enveloped(&xml, posicion, fecha_emision, firmador.as_ref(), &opciones)
    })
    .await
    .map_err(|_| ErrorFirma::Tarea)?
}

/// Opciones de verificación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcionesVerificacion {
    /// Instante en el que se evalúan la cadena, las CRL y `SigningTime`.
    pub instante: OffsetDateTime,
    /// Exige la política DIAN v2 (identificador y hash).
    pub politica_dian: bool,
    /// Exige `cbc:IssueDate` = fecha de la firma (FAD09e / CAD09e).
    pub fecha_emision: bool,
    /// `true`: la vigencia de la cadena se evalúa en el `SigningTime` (no
    /// en `instante`); la CRL sigue siendo la vigente en `instante` y un
    /// certificado revocado **después** de firmar no invalida la firma (ver
    /// [`crate::AnclaConfianza::validar_en`]). Para documentos de terceros
    /// que llegan después de firmados (buzón). `SigningTime` posterior a
    /// `instante` se rechaza igual (DC24).
    pub cadena_en_firma: bool,
}

impl OpcionesVerificacion {
    /// Verificación completa en `instante`.
    #[must_use]
    pub fn en(instante: OffsetDateTime) -> Self {
        Self {
            instante,
            politica_dian: true,
            fecha_emision: true,
            cadena_en_firma: false,
        }
    }

    /// Verificación de un documento recibido: cadena en el `SigningTime`,
    /// CRL de `instante` (ver [`OpcionesVerificacion::cadena_en_firma`]).
    #[must_use]
    pub fn recibido(instante: OffsetDateTime) -> Self {
        Self {
            cadena_en_firma: true,
            ..Self::en(instante)
        }
    }
}

/// Resultado de una verificación exitosa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmaVerificada {
    /// Algoritmo de `SignatureMethod`.
    pub algoritmo: AlgoritmoFirma,
    /// Certificado del firmante.
    pub firmante: Certificado,
    /// Cadena validada (firmante → raíz).
    pub cadena: Vec<Certificado>,
    /// `SigningTime`.
    pub instante_firma: OffsetDateTime,
    /// `ClaimedRole`.
    pub rol: RolFirmante,
    /// `DigestMethod` de la referencia al documento (`URI=""`).
    pub metodo_digest_documento: String,
    /// Digest del documento **recalculado y validado** (C14N inclusiva
    /// con *enveloped*): identifica el contenido firmado. Ver
    /// [`digest_documento`].
    pub digest_documento: Vec<u8>,
}

/// Único `ds:Signature` del documento, en
/// `/*/ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent` (§10.8,
/// pág. 642).
fn ubicar_firma(doc: &Documento) -> Result<usize, ErrorFirma> {
    let firmas = doc.buscar_todos(NS_DS, "Signature");
    let [sig] = firmas.as_slice() else {
        return Err(ErrorFirma::Estructura(
            "se espera exactamente un ds:Signature",
        ));
    };
    let sig = *sig;
    let padre = |i: usize| doc.elemento(i).and_then(|e| e.padre);
    let es_ext = |i: Option<usize>, local: &str| {
        i.and_then(|i| doc.elemento(i))
            .is_some_and(|e| e.es(NS_EXT, local))
    };
    let contenido = padre(sig);
    let extension = contenido.and_then(padre);
    let extensiones = extension.and_then(padre);
    if !(es_ext(contenido, "ExtensionContent")
        && es_ext(extension, "UBLExtension")
        && es_ext(extensiones, "UBLExtensions")
        && extensiones.and_then(padre) == Some(doc.raiz()))
    {
        return Err(ErrorFirma::Estructura(
            "ds:Signature fuera de /*/ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent",
        ));
    }
    Ok(sig)
}

/// **Recalcula** el digest del documento (lo que firma la referencia
/// `URI=""`: C14N inclusiva del documento sin su único `ds:Signature`, que
/// debe estar en su ubicación DIAN) con `metodo`. No lee ni confía en
/// ningún `DigestValue` declarado: cualquier otro contenido (p. ej. un
/// `ds:Reference` de señuelo en otra extensión) entra en el digest.
///
/// # Errors
/// [`ErrorFirma`] si el XML no se puede leer, la firma no es única o no
/// está en su lugar, o el método no es admitido.
pub fn digest_documento(xml: &[u8], metodo: &str) -> Result<Vec<u8>, ErrorFirma> {
    let doc = Documento::leer(xml)?;
    let sig = ubicar_firma(&doc)?;
    digest_con(
        metodo,
        &doc.canonizar_documento(&Modo::Inclusiva, Some(sig)),
    )
}

fn decodificar(s: &str) -> Result<Vec<u8>, ErrorFirma> {
    let limpio: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    B64.decode(limpio.as_bytes())
        .map_err(|_| ErrorFirma::Base64)
}

fn digest_con(uri: &str, datos: &[u8]) -> Result<Vec<u8>, ErrorFirma> {
    Ok(match uri {
        DIGEST_SHA256 => Sha256::digest(datos).to_vec(),
        DIGEST_SHA384 => Sha384::digest(datos).to_vec(),
        DIGEST_SHA512 => Sha512::digest(datos).to_vec(),
        _ => return Err(ErrorFirma::Algoritmo("DigestMethod")),
    })
}

/// Verifica la firma XAdES-EPES de un documento con la configuración por
/// defecto ([`OpcionesVerificacion::en`] ahora).
///
/// # Errors
/// [`ErrorFirma`].
pub fn verificar_firma(xml: &[u8], ancla: &AnclaConfianza) -> Result<FirmaVerificada, ErrorFirma> {
    verificar_firma_con(
        xml,
        ancla,
        &OpcionesVerificacion::en(OffsetDateTime::now_utc()),
    )
}

struct Ctx<'a> {
    doc: &'a Documento,
}

impl Ctx<'_> {
    fn hijo(
        &self,
        idx: usize,
        ns: &str,
        local: &str,
        que: &'static str,
    ) -> Result<usize, ErrorFirma> {
        self.doc
            .hijo(idx, ns, local)
            .ok_or(ErrorFirma::Estructura(que))
    }

    fn attr(&self, idx: usize, nombre: &str) -> Option<String> {
        self.doc
            .elemento(idx)
            .and_then(|e| e.atributo(nombre))
            .map(str::to_owned)
    }

    fn texto(&self, idx: usize) -> String {
        self.doc.texto(idx)
    }

    /// Digest declarado en una referencia o en `CertDigest`/`SigPolicyHash`
    /// (`ds:DigestMethod` + `ds:DigestValue`).
    fn digest_declarado(&self, idx: usize) -> Result<(String, Vec<u8>), ErrorFirma> {
        let dm = self.hijo(idx, NS_DS, "DigestMethod", "DigestMethod")?;
        let uri = self
            .attr(dm, "Algorithm")
            .ok_or(ErrorFirma::Estructura("DigestMethod/@Algorithm"))?;
        let dv = self.hijo(idx, NS_DS, "DigestValue", "DigestValue")?;
        Ok((uri, decodificar(&self.texto(dv))?))
    }
}

fn leer_instante(s: &str) -> Result<OffsetDateTime, ErrorFirma> {
    OffsetDateTime::parse(s.trim(), &time::format_description::well_known::Rfc3339)
        .map_err(|_| ErrorFirma::Estructura("SigningTime"))
}

/// Verifica la firma XAdES-EPES de un documento:
///
/// 1. un único `ds:Signature`; C14N inclusiva; RSA-SHA256/384/512;
/// 2. exactamente tres referencias (documento con *enveloped*, `KeyInfo` y
///    `SignedProperties` de **esta** firma) y sus digests recalculados;
/// 3. `SignatureValue` sobre `SignedInfo` canónico con el certificado de
///    `KeyInfo` (ZE02);
/// 4. `SigningCertificate` corresponde al firmante (digest y serial);
/// 5. cadena hasta el ancla, vigencia y CRL en `instante` (ZD02-ZD06), usos
///    de la llave (ZD07) y `SigningTime` dentro de la validez y no futuro;
/// 6. política DIAN v2 y rol, y `IssueDate` = fecha de la firma (opcionales).
///
/// # Errors
/// [`ErrorFirma`].
#[allow(clippy::too_many_lines)]
pub fn verificar_firma_con(
    xml: &[u8],
    ancla: &AnclaConfianza,
    op: &OpcionesVerificacion,
) -> Result<FirmaVerificada, ErrorFirma> {
    let doc = Documento::leer(xml)?;
    let cx = Ctx { doc: &doc };
    let sig = ubicar_firma(&doc)?;
    // DC01: el Id es obligatorio (lo referencia QualifyingProperties/@Target).
    let id_firma = cx
        .attr(sig, "Id")
        .filter(|i| !i.is_empty())
        .ok_or(ErrorFirma::Estructura("ds:Signature sin Id"))?;
    let si = cx.hijo(sig, NS_DS, "SignedInfo", "SignedInfo")?;
    let cm = cx.hijo(
        si,
        NS_DS,
        "CanonicalizationMethod",
        "CanonicalizationMethod",
    )?;
    if cx.attr(cm, "Algorithm").as_deref() != Some(C14N) {
        return Err(ErrorFirma::Algoritmo("CanonicalizationMethod"));
    }
    let sm = cx.hijo(si, NS_DS, "SignatureMethod", "SignatureMethod")?;
    let alg = cx
        .attr(sm, "Algorithm")
        .and_then(|u| AlgoritmoFirma::desde_uri(&u))
        .ok_or(ErrorFirma::Algoritmo("SignatureMethod"))?;

    // KeyInfo y SignedProperties de esta firma.
    let keyinfo = cx.hijo(sig, NS_DS, "KeyInfo", "KeyInfo")?;
    let objeto = cx.hijo(sig, NS_DS, "Object", "Object")?;
    let qp = cx.hijo(
        objeto,
        NS_XADES,
        "QualifyingProperties",
        "QualifyingProperties",
    )?;
    if cx.attr(qp, "Target").as_deref() != Some(format!("#{id_firma}").as_str()) {
        return Err(ErrorFirma::Referencia("QualifyingProperties/@Target"));
    }
    let props = cx.hijo(qp, NS_XADES, "SignedProperties", "SignedProperties")?;

    let referencias: Vec<usize> = doc
        .hijos(si)
        .filter(|&c| doc.elemento(c).is_some_and(|e| e.es(NS_DS, "Reference")))
        .collect();
    if referencias.len() != 3 {
        return Err(ErrorFirma::Estructura("se esperan tres ds:Reference"));
    }
    let (mut vista_doc, mut vista_ki, mut vista_sp) = (false, false, false);
    let mut digest_doc: Option<(String, Vec<u8>)> = None;
    for r in referencias {
        let uri = cx
            .attr(r, "URI")
            .ok_or(ErrorFirma::Referencia("Reference sin URI"))?;
        let transformaciones: Vec<String> = match doc.hijo(r, NS_DS, "Transforms") {
            Some(t) => doc
                .hijos(t)
                .map(|x| cx.attr(x, "Algorithm").unwrap_or_default())
                .collect(),
            None => Vec::new(),
        };
        let (metodo, valor) = cx.digest_declarado(r)?;
        let (que, canonico) = if uri.is_empty() {
            let ok = matches!(
                transformaciones.as_slice(),
                [e] if e == ENVELOPED
            ) || matches!(
                transformaciones.as_slice(),
                [e, c] if e == ENVELOPED && c == C14N
            );
            if !ok || vista_doc {
                return Err(ErrorFirma::Referencia("documento"));
            }
            vista_doc = true;
            (
                "documento",
                doc.canonizar_documento(&Modo::Inclusiva, Some(sig)),
            )
        } else {
            let id = uri
                .strip_prefix('#')
                .ok_or(ErrorFirma::Referencia("URI externa"))?;
            let destino = doc
                .por_id(id)
                .ok_or(ErrorFirma::Referencia("Id inexistente"))?;
            let ok_t = transformaciones.is_empty()
                || matches!(transformaciones.as_slice(), [c] if c == C14N);
            if !ok_t {
                return Err(ErrorFirma::Referencia("transformación no admitida"));
            }
            let que = if destino == keyinfo && !vista_ki {
                vista_ki = true;
                "KeyInfo"
            } else if destino == props && !vista_sp {
                if cx.attr(r, "Type").as_deref() != Some(TIPO_SIGNED_PROPERTIES) {
                    return Err(ErrorFirma::Referencia("Type de SignedProperties"));
                }
                vista_sp = true;
                "SignedProperties"
            } else {
                return Err(ErrorFirma::Referencia("apunta fuera de la firma"));
            };
            (que, doc.canonizar_subarbol(destino, &Modo::Inclusiva, None))
        };
        if digest_con(&metodo, &canonico)? != valor {
            return Err(ErrorFirma::Digest(que));
        }
        if que == "documento" {
            digest_doc = Some((metodo, valor));
        }
    }
    let (metodo_digest_documento, digest_documento) =
        digest_doc.ok_or(ErrorFirma::Referencia("documento"))?;

    // Certificados de KeyInfo.
    let x509data = cx.hijo(keyinfo, NS_DS, "X509Data", "X509Data")?;
    let certificados: Vec<Certificado> = doc
        .hijos(x509data)
        .filter(|&c| {
            doc.elemento(c)
                .is_some_and(|e| e.es(NS_DS, "X509Certificate"))
        })
        .map(|c| Certificado::desde_der(&decodificar(&cx.texto(c))?).map_err(ErrorFirma::from))
        .collect::<Result<_, _>>()?;
    if certificados.is_empty() {
        return Err(ErrorFirma::Estructura("X509Certificate"));
    }

    // SignedSignatureProperties.
    let ssp = cx.hijo(
        props,
        NS_XADES,
        "SignedSignatureProperties",
        "SignedSignatureProperties",
    )?;
    let st = cx.hijo(ssp, NS_XADES, "SigningTime", "SigningTime")?;
    let instante_firma = leer_instante(&cx.texto(st))?;
    let sc = cx.hijo(ssp, NS_XADES, "SigningCertificate", "SigningCertificate")?;
    let primero = cx.hijo(sc, NS_XADES, "Cert", "SigningCertificate/Cert")?;
    let cd = cx.hijo(primero, NS_XADES, "CertDigest", "CertDigest")?;
    let (metodo_cert, digest_cert) = cx.digest_declarado(cd)?;
    let is = cx.hijo(primero, NS_XADES, "IssuerSerial", "IssuerSerial")?;
    let serial_decl = cx.texto(cx.hijo(is, NS_DS, "X509SerialNumber", "X509SerialNumber")?);
    let mut firmante = None;
    for c in &certificados {
        if digest_con(&metodo_cert, c.der())? == digest_cert {
            firmante = Some(c.clone());
            break;
        }
    }
    let firmante = firmante.ok_or(ErrorFirma::CertificadoNoCoincide)?;
    if serial_decl.trim().trim_start_matches('0') != firmante.serial().trim_start_matches('0') {
        return Err(ErrorFirma::CertificadoNoCoincide);
    }

    // SignatureValue (ZE02).
    let sv = cx.hijo(sig, NS_DS, "SignatureValue", "SignatureValue")?;
    let valor = decodificar(&cx.texto(sv))?;
    let si_can = doc.canonizar_subarbol(si, &Modo::Inclusiva, None);
    if !firmante.verificar_rsa(alg, &si_can, &valor)? {
        return Err(ErrorFirma::ValorFirma);
    }

    // Certificado: cadena, CRL, usos y fechas.
    if instante_firma > op.instante {
        return Err(ErrorFirma::FechaFirmaFutura);
    }
    if !firmante.vigente_en(instante_firma) {
        return Err(ErrorFirma::FechaFueraDeVigencia);
    }
    let extras: Vec<Certificado> = certificados
        .iter()
        .filter(|c| c.der() != firmante.der())
        .cloned()
        .collect();
    let cadena = if op.cadena_en_firma {
        ancla.validar_en(&firmante, &extras, instante_firma, op.instante)?
    } else {
        ancla.validar(&firmante, &extras, op.instante)?
    };
    if !firmante.uso_firma_no_repudio() {
        return Err(ErrorCertificado::UsoDeLlave.into());
    }

    // Política y rol.
    if op.politica_dian {
        let spi = cx.hijo(
            ssp,
            NS_XADES,
            "SignaturePolicyIdentifier",
            "SignaturePolicyIdentifier",
        )?;
        let spid = cx.hijo(spi, NS_XADES, "SignaturePolicyId", "SignaturePolicyId")?;
        let sigpid = cx.hijo(spid, NS_XADES, "SigPolicyId", "SigPolicyId")?;
        let ident = cx.texto(cx.hijo(sigpid, NS_XADES, "Identifier", "Identifier")?);
        if ident != POLITICA_URL && ident != POLITICA_URL_HISTORICA {
            return Err(ErrorFirma::Politica);
        }
        let sph = cx.hijo(spid, NS_XADES, "SigPolicyHash", "SigPolicyHash")?;
        let (metodo, valor) = cx.digest_declarado(sph)?;
        let esperado = match metodo.as_str() {
            DIGEST_SHA256 => POLITICA_HASH_SHA256,
            DIGEST_SHA384 => POLITICA_HASH_SHA384,
            DIGEST_SHA512 => POLITICA_HASH_SHA512,
            _ => return Err(ErrorFirma::Politica),
        };
        if decodificar(esperado)? != valor {
            return Err(ErrorFirma::Politica);
        }
    }
    let sr = cx.hijo(ssp, NS_XADES, "SignerRole", "SignerRole")?;
    let crs = cx.hijo(sr, NS_XADES, "ClaimedRoles", "ClaimedRoles")?;
    let cr = cx.hijo(crs, NS_XADES, "ClaimedRole", "ClaimedRole")?;
    let rol = match cx.texto(cr).trim() {
        "supplier" => RolFirmante::Facturador,
        "third party" | "thirdparty" => RolFirmante::Tercero,
        _ => return Err(ErrorFirma::Rol),
    };

    // FAD09e / CAD09e.
    if op.fecha_emision {
        let raiz = doc.raiz();
        if let Some(fe) = doc.hijo(raiz, NS_CBC, "IssueDate") {
            let fecha = instante_firma.to_offset(bogota()).date();
            if crate::codigos::texto_fecha(fecha) != cx.texto(fe).trim() {
                return Err(ErrorFirma::FechaEmisionDistinta);
            }
        }
    }
    Ok(FirmaVerificada {
        algoritmo: alg,
        firmante,
        cadena,
        instante_firma,
        rol,
        metodo_digest_documento,
        digest_documento,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pruebas {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn signing_time_en_bogota() {
        assert_eq!(
            texto_signing_time(datetime!(2026-12-18 15:30:15.123 UTC)),
            "2026-12-18T10:30:15.123-05:00"
        );
        assert_eq!(
            texto_signing_time(datetime!(2026-12-19 03:00:00 UTC)),
            "2026-12-18T22:00:00.000-05:00"
        );
        let t = leer_instante("2019-06-21T19:09:35.993-05:00").unwrap();
        assert_eq!(t.offset(), bogota());
    }

    #[test]
    fn uuid_aleatorio() {
        let a = uuid_v4().unwrap();
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
        assert_ne!(a, uuid_v4().unwrap());
    }

    #[test]
    fn ranuras() {
        let ok = br#"<a xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"><ext:ExtensionContent></ext:ExtensionContent></a>"#;
        let p = ok
            .windows(22)
            .position(|w| w == b"<ext:ExtensionContent>")
            .unwrap()
            + 22;
        assert!(analizar_ranura(ok, p).is_ok());
        assert!(matches!(
            analizar_ranura(ok, p - 1),
            Err(ErrorFirma::Ranura)
        ));
        assert!(matches!(analizar_ranura(ok, 0), Err(ErrorFirma::Ranura)));
        let otro = br#"<a xmlns:ext="urn:otro"><ext:ExtensionContent></ext:ExtensionContent></a>"#;
        let p = otro
            .windows(22)
            .position(|w| w == b"<ext:ExtensionContent>")
            .unwrap()
            + 22;
        assert!(matches!(analizar_ranura(otro, p), Err(ErrorFirma::Ranura)));
        assert!(matches!(
            analizar_ranura(ok, ok.len() + 5),
            Err(ErrorFirma::Ranura)
        ));
    }
}
