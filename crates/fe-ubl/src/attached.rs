//! `AttachedDocument`: contenedor electrónico para el adquirente (anexo
//! técnico 1.9, §6.4, pág. 263-271).
//!
//! # Estructura (pág. 263-268 y ejemplo de pág. 269-271)
//!
//! ```text
//! AttachedDocument (xmlns ...:AttachedDocument-2)
//!   ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent/ds:Signature   FAC01-FAC03
//!   cbc:UBLVersionID          "UBL 2.1"                                    AE02
//!   cbc:CustomizationID       "Documentos adjuntos"                        AE03
//!   cbc:ProfileID             "Factura Electrónica de Venta"               AE04
//!   cbc:ProfileExecutionID    el del documento (1 producción, 2 pruebas)   AE04a
//!   cbc:ID                    consecutivo propio del generador             AE04b
//!   cbc:IssueDate / IssueTime generación del contenedor (>= documento)     AE05-AE06
//!   cbc:DocumentType          "Contenedor de Factura Electrónica"          AE08
//!   cbc:ParentDocumentID      número del documento (cbc:ID)                AE08a
//!   cac:SenderParty/cac:PartyTaxScheme     emisor (RegistrationName, CompanyID
//!                                          @schemeAgencyID=195 @schemeID=DV @schemeName,
//!                                          TaxLevelCode, TaxScheme)     AE09-AE20
//!   cac:ReceiverParty/cac:PartyTaxScheme   adquirente (igual)            AE21-AE32
//!   cac:Attachment/cac:ExternalReference                                   AE33-AE37
//!     cbc:MimeCode "text/xml", cbc:EncodingCode "UTF-8",
//!     cbc:Description <![CDATA[documento firmado, byte a byte]]>
//!   cac:ParentDocumentLineReference                                        AE38-AE55
//!     cbc:LineID 1
//!     cac:DocumentReference
//!       cbc:ID (número), cbc:UUID @schemeName (CUFE-SHA384 / CUDE-SHA384),
//!       cbc:IssueDate (de la respuesta), cbc:DocumentType "ApplicationResponse",
//!       cac:Attachment/cac:ExternalReference (MimeCode, EncodingCode,
//!         cbc:Description <![CDATA[ApplicationResponse de la DIAN]]>),
//!       cac:ResultOfVerification: ValidatorID (DIAN), ValidationResultCode
//!         (ResponseCode del ApplicationResponse, p. ej. "02"),
//!         ValidationDate, ValidationTime (IssueDate/IssueTime del AR)
//! ```
//!
//! El orden de los elementos es el del XSD de la caja
//! (`UBL-AttachedDocument-2.1.xsd`, `DocumentReferenceType`,
//! `LineReferenceType`, `ExternalReferenceType`, `ResultOfVerificationType`).
//!
//! # Firma
//!
//! FAC01-FAC03 (pág. 263-264) exigen `ds:Signature` en
//! `/AttachedDocument/ext:UBLExtensions/ext:UBLExtension/ext:ExtensionContent`
//! y la política de firma lista el `AttachedDocument` entre los documentos
//! firmados (pág. 642): se firma con el mismo `Signer` y la misma
//! XAdES-EPES que la factura ([`fe_crypto::firmar_enveloped`]). Solo lleva
//! **una** `UBLExtension` (la de la firma): el anexo no define
//! `sts:DianExtensions` para el contenedor (las filas FAC01/FAC02 son las de
//! la factura copiadas; el ejemplo de la pág. 269 no trae extensiones).
//!
//! Como el contenedor lleva CDATA, **no** es su propia forma canónica (C14N
//! reemplaza el CDATA por texto escapado): el digest se calcula
//! canonizando ([`ModoDigest::Canonizar`]). El CDATA se conserva en la
//! salida para que la factura de adentro sea byte a byte la firmada.
//!
//! # Determinismo
//!
//! Los mismos datos dan los mismos bytes: la fecha del contenedor y de la
//! firma es un instante que pasa el llamador (el worker usa el de la
//! validación de la DIAN), el `Id` de la firma se deriva del CUFE y la firma
//! RSA PKCS#1 v1.5 es determinista. Así un reintento del worker vuelve a
//! producir el mismo objeto (el almacén WORM no admite otro contenido en la
//! misma llave).

use fe_crypto::xades::{ModoDigest, OpcionesFirma, RolFirmante};
use fe_crypto::{ErrorFirma, Signer};
use quick_xml::events::{BytesCData, Event};
use time::{Date, OffsetDateTime, UtcOffset};

use crate::error::ErrorUbl;
use crate::escritor::{Escritor, validar_texto};
use crate::leer::{Limites, Nodo, leer_con};

/// `cbc:CustomizationID` (AE03).
pub const CUSTOMIZATION_ATTACHED: &str = "Documentos adjuntos";
/// `cbc:ProfileID` (AE04).
pub const PROFILE_ATTACHED: &str = "Factura Electrónica de Venta";
/// `cbc:DocumentType` del contenedor (AE08).
pub const TIPO_CONTENEDOR: &str = "Contenedor de Factura Electrónica";
/// `cbc:DocumentType` de la respuesta (AE45).
pub const TIPO_RESPUESTA: &str = "ApplicationResponse";
/// `cbc:ValidatorID` (AE52).
pub const VALIDADOR_DIAN: &str = "Unidad Especial Dirección de Impuestos y Aduanas Nacionales";

const NS_ATTACHED: &str = "urn:oasis:names:specification:ubl:schema:xsd:AttachedDocument-2";
const NS_CAC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2";
const NS_CBC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";
const NS_EXT: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const NS_XADES141: &str = "http://uri.etsi.org/01903/v1.4.1#";

const RANURA: &str = "<ext:ExtensionContent></ext:ExtensionContent>";

/// Límite de cada documento contenido (la DIAN limita el XML a 500 KB,
/// ZA01; el correo al adquirente a 2 MB, pág. 635).
pub const MAX_CONTENIDO: usize = 2 * 1024 * 1024;

/// Error al armar el contenedor.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorAttached {
    /// El documento o la respuesta no se pueden leer o les falta un campo.
    #[error("dato inválido para el AttachedDocument: {0}")]
    Dato(&'static str),
    /// La respuesta de la DIAN no corresponde al documento (otro CUFE).
    #[error("el ApplicationResponse no corresponde al documento")]
    RespuestaDeOtroDocumento,
    /// Error de escritura.
    #[error(transparent)]
    Ubl(#[from] ErrorUbl),
    /// Error de la firma.
    #[error(transparent)]
    Firma(#[from] ErrorFirma),
}

/// Datos de la validación de la DIAN leídos del `ApplicationResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validacion {
    /// `DocumentResponse/Response/ResponseCode` (`02` validado).
    pub codigo: String,
    /// `cbc:IssueDate` del ApplicationResponse (`AAAA-MM-DD`).
    pub fecha: String,
    /// `cbc:IssueTime` del ApplicationResponse, tal cual.
    pub hora: String,
    /// `DocumentResponse/DocumentReference/UUID`: CUFE/CUDE validado.
    pub uuid: Option<String>,
    /// Instante de la validación (`-05:00` si la hora no trae zona).
    pub instante: OffsetDateTime,
}

fn bogota() -> UtcOffset {
    UtcOffset::from_hms(-5, 0, 0).unwrap_or(UtcOffset::UTC)
}

fn leer_utf8(xml: &[u8], que: &'static str) -> Result<Nodo, ErrorAttached> {
    if xml.len() > MAX_CONTENIDO {
        return Err(ErrorAttached::Dato(que));
    }
    let s = std::str::from_utf8(xml).map_err(|_| ErrorAttached::Dato(que))?;
    leer_con(
        s,
        &Limites {
            max_bytes: MAX_CONTENIDO,
            ..Limites::default()
        },
    )
    .map_err(|_| ErrorAttached::Dato(que))
}

fn fecha(s: &str) -> Option<Date> {
    let f = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").ok()?;
    Date::parse(s.trim(), &f).ok()
}

/// `HH:MM:SS[.fff][Z|±HH:MM]` → hora y desplazamiento (`-05:00` si falta).
fn hora(s: &str) -> Option<(time::Time, UtcOffset)> {
    let s = s.trim();
    let base = s.get(..8)?;
    let f = time::format_description::parse_borrowed::<2>("[hour]:[minute]:[second]").ok()?;
    let t = time::Time::parse(base, &f).ok()?;
    let resto = s.get(8..)?;
    let resto = resto.strip_prefix('.').map_or(resto, |r| {
        r.trim_start_matches(|c: char| c.is_ascii_digit())
    });
    let offset = match resto {
        "" => bogota(),
        "Z" => UtcOffset::UTC,
        z => {
            let signo = match z.get(..1)? {
                "-" => -1i8,
                "+" => 1i8,
                _ => return None,
            };
            let h: i8 = z.get(1..3)?.parse().ok()?;
            let m: i8 = z.get(4..6)?.parse().ok()?;
            if z.get(3..4)? != ":" || z.len() != 6 {
                return None;
            }
            UtcOffset::from_hms(signo.saturating_mul(h), signo.saturating_mul(m), 0).ok()?
        }
    };
    Some((t, offset))
}

/// Lee la validación de un `ApplicationResponse` de la DIAN.
///
/// # Errors
/// [`ErrorAttached::Dato`] si no es un `ApplicationResponse` legible.
pub fn leer_validacion(application_response: &[u8]) -> Result<Validacion, ErrorAttached> {
    let r = leer_utf8(application_response, "ApplicationResponse")?;
    if r.nombre != "ApplicationResponse" {
        return Err(ErrorAttached::Dato("ApplicationResponse"));
    }
    let codigo = r
        .texto_en(&["DocumentResponse", "Response", "ResponseCode"])
        .filter(|c| !c.is_empty())
        .ok_or(ErrorAttached::Dato("ResponseCode"))?
        .to_owned();
    let f = r
        .texto_en(&["IssueDate"])
        .ok_or(ErrorAttached::Dato("IssueDate"))?
        .to_owned();
    let h = r
        .texto_en(&["IssueTime"])
        .ok_or(ErrorAttached::Dato("IssueTime"))?
        .to_owned();
    let d = fecha(&f).ok_or(ErrorAttached::Dato("IssueDate"))?;
    let (t, o) = hora(&h).ok_or(ErrorAttached::Dato("IssueTime"))?;
    let uuid = r
        .texto_en(&["DocumentResponse", "DocumentReference", "UUID"])
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    Ok(Validacion {
        codigo,
        fecha: f,
        hora: h,
        uuid,
        instante: time::PrimitiveDateTime::new(d, t).assume_offset(o),
    })
}

/// Datos de un `PartyTaxScheme` copiados del documento.
struct Parte {
    nombre: String,
    id: String,
    attrs: Vec<(&'static str, String)>,
    nivel: Option<(String, Option<String>)>,
    esquema_id: String,
    esquema_nombre: String,
}

fn parte(raiz: &Nodo, rol: &'static str) -> Result<Parte, ErrorAttached> {
    let pts = raiz
        .ruta(&[rol, "Party", "PartyTaxScheme"])
        .ok_or(ErrorAttached::Dato("PartyTaxScheme"))?;
    let texto = |r: &[&str], q: &'static str| {
        pts.texto_en(r)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .ok_or(ErrorAttached::Dato(q))
    };
    let cid = pts
        .ruta(&["CompanyID"])
        .ok_or(ErrorAttached::Dato("CompanyID"))?;
    let attrs = ["schemeAgencyID", "schemeID", "schemeName"]
        .into_iter()
        .filter_map(|k| cid.atributo(k).map(|v| (k, v.to_owned())))
        .collect();
    let nivel = pts.ruta(&["TaxLevelCode"]).and_then(|n| {
        (!n.texto.is_empty()).then(|| (n.texto.clone(), n.atributo("listName").map(str::to_owned)))
    });
    Ok(Parte {
        nombre: texto(&["RegistrationName"], "RegistrationName")?,
        id: texto(&["CompanyID"], "CompanyID")?,
        attrs,
        nivel,
        esquema_id: texto(&["TaxScheme", "ID"], "TaxScheme/ID")?,
        esquema_nombre: texto(&["TaxScheme", "Name"], "TaxScheme/Name")?,
    })
}

fn escribir_parte(e: &mut Escritor, rol: &'static str, p: &Parte) -> Result<(), ErrorUbl> {
    e.abrir(rol, &[])?;
    e.abrir("cac:PartyTaxScheme", &[])?;
    e.hoja("cbc:RegistrationName", &p.nombre)?;
    let attrs: Vec<(&str, &str)> = p.attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    e.hoja_con("cbc:CompanyID", &attrs, &p.id)?;
    if let Some((nivel, lista)) = &p.nivel {
        match lista {
            Some(l) => e.hoja_con("cbc:TaxLevelCode", &[("listName", l)], nivel)?,
            None => e.hoja("cbc:TaxLevelCode", nivel)?,
        }
    }
    e.abrir("cac:TaxScheme", &[])?;
    e.hoja("cbc:ID", &p.esquema_id)?;
    e.hoja("cbc:Name", &p.esquema_nombre)?;
    e.cerrar("cac:TaxScheme")?;
    e.cerrar("cac:PartyTaxScheme")?;
    e.cerrar(rol)
}

/// Secciones CDATA consecutivas que llevan `s` byte a byte. Un `]]>` dentro
/// del contenido (posible en un comentario o en un CDATA del documento) se
/// parte entre dos secciones: `…]]` | `>…` (la forma estándar; el texto
/// del elemento es la concatenación). [`contenidos`] las vuelve a unir.
fn partes_cdata(s: &str) -> Vec<&str> {
    let mut v = Vec::new();
    let mut resto = s;
    while let Some(i) = resto.find("]]>") {
        let corte = i + 2;
        v.push(&resto[..corte]);
        resto = &resto[corte..];
    }
    v.push(resto);
    v
}

fn cdata(e: &mut Escritor, contenido: &[u8]) -> Result<(), ErrorAttached> {
    let s = std::str::from_utf8(contenido).map_err(|_| ErrorAttached::Dato("UTF-8"))?;
    validar_texto("cbc:Description", s)?;
    e.abrir("cbc:Description", &[])?;
    for p in partes_cdata(s) {
        e.evento(Event::CData(BytesCData::new(p)))?;
    }
    e.cerrar("cbc:Description")?;
    Ok(())
}

fn referencia_externa(e: &mut Escritor, contenido: &[u8]) -> Result<(), ErrorAttached> {
    e.abrir("cac:Attachment", &[])?;
    e.abrir("cac:ExternalReference", &[])?;
    e.hoja("cbc:MimeCode", "text/xml")?;
    e.hoja("cbc:EncodingCode", "UTF-8")?;
    cdata(e, contenido)?;
    e.cerrar("cac:ExternalReference")?;
    e.cerrar("cac:Attachment")?;
    Ok(())
}

/// `AttachedDocument` sin firmar.
///
/// `Debug` no muestra el XML (trae datos del adquirente).
#[derive(Clone, PartialEq, Eq)]
pub struct AttachedGenerado {
    xml: Vec<u8>,
    instante: OffsetDateTime,
    id_firma: String,
}

impl std::fmt::Debug for AttachedGenerado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedGenerado")
            .field("bytes", &self.xml.len())
            .finish_non_exhaustive()
    }
}

impl AttachedGenerado {
    /// XML sin firmar.
    #[must_use]
    pub fn xml(&self) -> &[u8] {
        &self.xml
    }

    /// Posición de la ranura de la firma.
    #[must_use]
    pub fn posicion_firma(&self) -> Option<usize> {
        let r = RANURA.as_bytes();
        self.xml
            .windows(r.len())
            .position(|w| w == r)
            .map(|p| p.saturating_add("<ext:ExtensionContent>".len()))
    }

    /// Firma el contenedor (XAdES-EPES, digest canonizando por el CDATA).
    /// Bloqueante: desde `tokio`, en `spawn_blocking`.
    ///
    /// # Errors
    /// [`ErrorAttached::Firma`].
    pub fn firmar(&self, firmador: &dyn Signer) -> Result<Vec<u8>, ErrorAttached> {
        let pos = self
            .posicion_firma()
            .ok_or(ErrorAttached::Firma(ErrorFirma::Ranura))?;
        let opciones = OpcionesFirma {
            instante: self.instante,
            rol: RolFirmante::Facturador,
            id: Some(self.id_firma.clone()),
            modo: ModoDigest::Canonizar,
        };
        Ok(fe_crypto::firmar_enveloped(
            &self.xml,
            pos,
            Some(self.instante.date()),
            firmador,
            &opciones,
        )?)
    }
}

/// Arma el `AttachedDocument` de `documento_firmado` (factura o nota,
/// exactamente los bytes firmados) con el `ApplicationResponse` de la
/// DIAN. `id` es el consecutivo propio del contenedor (AE04b) e `instante`
/// su fecha y hora de generación (AE05-AE06), que también será la de la
/// firma; debe ser igual o posterior a la emisión del documento.
///
/// # Errors
/// [`ErrorAttached`].
pub fn generar_attached_document(
    documento_firmado: &[u8],
    application_response: &[u8],
    id: &str,
    instante: OffsetDateTime,
) -> Result<AttachedGenerado, ErrorAttached> {
    let doc = leer_utf8(documento_firmado, "documento")?;
    if !matches!(doc.nombre.as_str(), "Invoice" | "CreditNote" | "DebitNote") {
        return Err(ErrorAttached::Dato("raíz del documento"));
    }
    let validacion = leer_validacion(application_response)?;
    let numero = doc
        .texto_en(&["ID"])
        .filter(|t| !t.is_empty())
        .ok_or(ErrorAttached::Dato("cbc:ID"))?;
    let uuid = doc.ruta(&["UUID"]).ok_or(ErrorAttached::Dato("cbc:UUID"))?;
    let esquema_uuid = uuid
        .atributo("schemeName")
        .ok_or(ErrorAttached::Dato("UUID/@schemeName"))?;
    if validacion.uuid.as_deref().is_some_and(|u| u != uuid.texto) {
        return Err(ErrorAttached::RespuestaDeOtroDocumento);
    }
    let ambiente = doc
        .texto_en(&["ProfileExecutionID"])
        .filter(|a| matches!(*a, "1" | "2"))
        .ok_or(ErrorAttached::Dato("ProfileExecutionID"))?;
    let emision = doc
        .texto_en(&["IssueDate"])
        .and_then(fecha)
        .ok_or(ErrorAttached::Dato("IssueDate"))?;
    let instante = instante.to_offset(bogota());
    if instante.date() < emision {
        return Err(ErrorAttached::Dato(
            "IssueDate del contenedor anterior al documento",
        ));
    }
    let emisor = parte(&doc, "AccountingSupplierParty")?;
    let adquirente = parte(&doc, "AccountingCustomerParty")?;

    let mut e = Escritor::nuevo(
        documento_firmado
            .len()
            .saturating_add(application_response.len())
            .saturating_add(8 * 1024),
    );
    e.declaracion()?;
    e.abrir(
        "AttachedDocument",
        &[
            ("xmlns", NS_ATTACHED),
            ("xmlns:cac", NS_CAC),
            ("xmlns:cbc", NS_CBC),
            ("xmlns:ds", NS_DS),
            ("xmlns:ext", NS_EXT),
            ("xmlns:xades", NS_XADES),
            ("xmlns:xades141", NS_XADES141),
        ],
    )?;
    e.abrir("ext:UBLExtensions", &[])?;
    e.abrir("ext:UBLExtension", &[])?;
    e.vacio("ext:ExtensionContent")?;
    e.cerrar("ext:UBLExtension")?;
    e.cerrar("ext:UBLExtensions")?;
    e.hoja("cbc:UBLVersionID", "UBL 2.1")?;
    e.hoja("cbc:CustomizationID", CUSTOMIZATION_ATTACHED)?;
    e.hoja("cbc:ProfileID", PROFILE_ATTACHED)?;
    e.hoja("cbc:ProfileExecutionID", ambiente)?;
    e.hoja("cbc:ID", id)?;
    e.hoja("cbc:IssueDate", &fe_crypto::texto_fecha(instante.date()))?;
    e.hoja(
        "cbc:IssueTime",
        &format!(
            "{:02}:{:02}:{:02}-05:00",
            instante.hour(),
            instante.minute(),
            instante.second()
        ),
    )?;
    e.hoja("cbc:DocumentType", TIPO_CONTENEDOR)?;
    e.hoja("cbc:ParentDocumentID", numero)?;
    escribir_parte(&mut e, "cac:SenderParty", &emisor)?;
    escribir_parte(&mut e, "cac:ReceiverParty", &adquirente)?;
    referencia_externa(&mut e, documento_firmado)?;
    e.abrir("cac:ParentDocumentLineReference", &[])?;
    e.hoja("cbc:LineID", "1")?;
    e.abrir("cac:DocumentReference", &[])?;
    e.hoja("cbc:ID", numero)?;
    e.hoja_con("cbc:UUID", &[("schemeName", esquema_uuid)], &uuid.texto)?;
    e.hoja("cbc:IssueDate", &validacion.fecha)?;
    e.hoja("cbc:DocumentType", TIPO_RESPUESTA)?;
    referencia_externa(&mut e, application_response)?;
    e.abrir("cac:ResultOfVerification", &[])?;
    e.hoja("cbc:ValidatorID", VALIDADOR_DIAN)?;
    e.hoja("cbc:ValidationResultCode", &validacion.codigo)?;
    e.hoja("cbc:ValidationDate", &validacion.fecha)?;
    e.hoja("cbc:ValidationTime", &validacion.hora)?;
    e.cerrar("cac:ResultOfVerification")?;
    e.cerrar("cac:DocumentReference")?;
    e.cerrar("cac:ParentDocumentLineReference")?;
    e.cerrar("AttachedDocument")?;
    let cufe: String = uuid.texto.chars().take(32).collect();
    Ok(AttachedGenerado {
        xml: e.en_bytes(),
        instante,
        id_firma: format!("xmldsig-ad-{cufe}"),
    })
}

/// Extrae el contenido de los dos CDATA del contenedor (documento y
/// `ApplicationResponse`), byte a byte, para verificarlo.
///
/// # Errors
/// [`ErrorAttached::Dato`] si no trae exactamente dos CDATA.
pub fn contenidos(attached: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ErrorAttached> {
    let mut partes = Vec::with_capacity(2);
    let mut resto = attached;
    while let Some(i) = buscar(resto, b"<![CDATA[") {
        // Secciones pegadas (`]]><![CDATA[`) son un mismo contenido.
        let mut contenido = Vec::new();
        let mut desde = i.saturating_add(9);
        loop {
            let cola = resto.get(desde..).ok_or(ErrorAttached::Dato("CDATA"))?;
            let fin = buscar(cola, b"]]>").ok_or(ErrorAttached::Dato("CDATA"))?;
            contenido.extend_from_slice(cola.get(..fin).unwrap_or_default());
            resto = cola.get(fin.saturating_add(3)..).unwrap_or_default();
            if resto.starts_with(b"<![CDATA[") {
                desde = 9;
            } else {
                break;
            }
        }
        partes.push(contenido);
    }
    let mut it = partes.into_iter();
    match (it.next(), it.next(), it.next()) {
        (Some(a), Some(b), None) => Ok((a, b)),
        _ => Err(ErrorAttached::Dato("se esperan dos CDATA")),
    }
}

fn buscar(h: &[u8], aguja: &[u8]) -> Option<usize> {
    h.windows(aguja.len()).position(|w| w == aguja)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn horas_de_la_respuesta() {
        let (t, o) = hora("13:23:45-05:00").unwrap();
        assert_eq!((t.hour(), t.minute(), t.second()), (13, 23, 45));
        assert_eq!(o.whole_hours(), -5);
        assert_eq!(hora("13:23:45").unwrap().1.whole_hours(), -5);
        assert_eq!(hora("13:23:45.1234567-05:00").unwrap().1.whole_hours(), -5);
        assert_eq!(hora("01:02:03Z").unwrap().1, UtcOffset::UTC);
        assert!(hora("13:23").is_none());
        assert!(hora("13:23:45-0500").is_none());
    }

    #[test]
    fn cdata_con_cierre_dentro_se_parte_y_se_recupera() {
        assert_eq!(partes_cdata("a]]>b]]>"), vec!["a]]", ">b]]", ">"]);
        assert_eq!(partes_cdata("sin cierre"), vec!["sin cierre"]);
        let mut e = Escritor::nuevo(64);
        e.abrir("r", &[]).unwrap();
        cdata(&mut e, b"<x><!-- ]]> --></x>").unwrap();
        cdata(&mut e, b"segundo").unwrap();
        e.cerrar("r").unwrap();
        let xml = e.en_bytes();
        let (a, b) = contenidos(&xml).unwrap();
        assert_eq!(a, b"<x><!-- ]]> --></x>");
        assert_eq!(b, b"segundo");
        // XML bien formado: el texto del elemento es el contenido original.
        let s = String::from_utf8(xml).unwrap();
        let raiz = crate::leer::leer(&s).unwrap();
        assert_eq!(
            raiz.todos("Description").next().unwrap().texto,
            "<x><!-- ]]> --></x>"
        );
    }

    #[test]
    fn respuesta_invalida() {
        assert!(leer_validacion(b"<Invoice/>").is_err());
        assert!(leer_validacion(b"no es xml").is_err());
    }
}
