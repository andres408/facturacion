//! Eventos RADIAN: `ApplicationResponse` de la factura electrónica de
//! venta (anexo técnico 1.9, §6.5.4-6.5.6, pág. 277-302; reglas AAxxx,
//! pág. 605-619; CUDE §11.5, pág. 670-672).
//!
//! Estructura generada (en este orden, el del XSD
//! `UBL-ApplicationResponse-2.1.xsd`):
//!
//! - `ext:UBLExtensions`: `sts:DianExtensions` (InvoiceSource `CO`,
//!   SoftwareProvider, SoftwareSecurityCode, AuthorizationProvider DIAN y
//!   `sts:QRCode` con la URL de consulta y el **CUFE de la factura
//!   referenciada**, AAB36 pág. 281) y la ranura de la firma (AAC01).
//! - `cbc:UBLVersionID` `UBL 2.1` (AAD01), `cbc:CustomizationID` `1`
//!   (AAD02), `cbc:ProfileID` (AAD03), `cbc:ProfileExecutionID` (AAD04),
//!   `cbc:ID` consecutivo propio (AAD05), `cbc:UUID` CUDE-SHA384 con
//!   `@schemeID` = ambiente (AAD06-AAD08), `cbc:IssueDate`/`IssueTime`
//!   (AAD09-AAD10; la firma lleva la misma fecha, AAD09e).
//! - `cbc:Note`: obligatoria en `034` (AAD11a, texto de la pág. 301).
//! - `cac:SenderParty` / `cac:ReceiverParty` con `cac:PartyTaxScheme`
//!   (AAF01-AAF20, AAG01-AAG23).
//! - `cac:DocumentResponse`: `Response` (`ResponseCode` y `Description`;
//!   en `031` con `@listID` y `@name` del concepto, tabla 13.3.12),
//!   `DocumentReference` (número, CUFE `@schemeName` CUFE-SHA384 y
//!   `DocumentTypeCode`) y, en `030` y `032`, `IssuerParty/Person`
//!   (AAH11-AAH19).
//!
//! Los ejemplos de la caja traen en `cbc:Note` la cadena del CUDE **con el
//! PIN**; aquí nunca se escribe.

use fe_crypto::{
    Ambiente, DatosCudeEvento, PinSoftware, cude_evento, software_security_code, texto_fecha,
    texto_hora,
};
use fe_domain::catalogos::TipoOrganizacion;
use fe_domain::radian::{ConceptoReclamo, TipoEvento};
use fe_domain::{Cufe, FechaHora, Identificacion};
use time::OffsetDateTime;

use crate::error::{ErrorUbl, ErrorVerificacion};
use crate::escritor::{Escritor, R};
use crate::generar::{AGENCIA, AGENCIA_ID, DV_DIAN, NIT_DIAN, XmlGenerado};
use crate::leer::{Limites, Nodo, leer_con};
use crate::verificar::ESQUEMA_CUDE;

/// `cbc:ProfileID` (AAD03, pág. 282).
pub const PERFIL_EVENTO: &str = "DIAN 2.1: ApplicationResponse de la Factura Electrónica de Venta";
/// `cbc:CustomizationID` (AAD02).
pub const CUSTOMIZATION_EVENTO: &str = "1";
/// Espacio de nombres de la raíz.
pub const NS_APPLICATION_RESPONSE: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2";
/// Tamaño máximo de un evento que se lee (1 MiB).
pub const MAX_EVENTO: usize = 1024 * 1024;
/// Razón social de la DIAN como receptora de la aceptación tácita
/// (ejemplo `034` de la caja).
pub const RAZON_SOCIAL_DIAN: &str =
    "Unidad Administrativa Especial Dirección de Impuestos y Aduanas Nacionales";

/// Una parte (`SenderParty` o `ReceiverParty`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParteEvento {
    /// `cbc:RegistrationName`.
    pub razon_social: String,
    /// `cbc:CompanyID` (`@schemeID` = DV, `@schemeName` = tipo).
    pub identificacion: Identificacion,
    /// `@schemeVersionID` = tipo de organización.
    pub tipo_organizacion: TipoOrganizacion,
}

impl ParteEvento {
    /// La DIAN (receptora del `034`).
    ///
    /// # Panics
    /// Nunca: NIT y DV constantes válidos.
    #[must_use]
    #[allow(clippy::missing_panics_doc)]
    pub fn dian() -> Self {
        Self {
            razon_social: RAZON_SOCIAL_DIAN.into(),
            identificacion: Identificacion::nueva(
                fe_domain::catalogos::TipoDocumentoIdentidad::Nit,
                NIT_DIAN,
                Some(4),
            )
            .unwrap_or_else(|_| unreachable!("NIT de la DIAN")),
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        }
    }
}

/// Persona que firma el acuse o el recibo (`IssuerParty/Person`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaEvento {
    /// Identificación (`cbc:ID`, `@schemeName` tipo, `@schemeID` DV).
    pub identificacion: Identificacion,
    /// `cbc:FirstName`.
    pub nombres: String,
    /// `cbc:FamilyName`.
    pub apellidos: String,
    /// `cbc:JobTitle`.
    pub cargo: Option<String>,
    /// `cbc:OrganizationDepartment`.
    pub area: Option<String>,
}

/// Documento referenciado (`DocumentReference`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenciaEvento {
    /// `cbc:ID`: número de la factura.
    pub numero: String,
    /// `cbc:UUID`: CUFE.
    pub cufe: Cufe,
    /// `cbc:DocumentTypeCode` (`01`, …).
    pub tipo_documento: String,
}

/// Datos de un evento a generar.
#[derive(Debug, Clone)]
pub struct DatosEvento {
    /// Tipo.
    pub tipo: TipoEvento,
    /// Concepto (solo `031`).
    pub concepto: Option<ConceptoReclamo>,
    /// `cbc:ID`.
    pub numero: String,
    /// Fecha y hora (también la de la firma).
    pub emision: FechaHora,
    /// Quien genera el evento.
    pub emisor: ParteEvento,
    /// Destinatario.
    pub receptor: ParteEvento,
    /// Factura.
    pub referencia: ReferenciaEvento,
    /// Persona (`030` y `032`).
    pub persona: Option<PersonaEvento>,
    /// Notas (en `034`, la de [`nota_tacita`]).
    pub notas: Vec<String>,
    /// Ambiente.
    pub ambiente: Ambiente,
    /// `sts:SoftwareID`.
    pub software_id: String,
    /// `sts:ProviderID`.
    pub proveedor: Identificacion,
}

/// Nota obligatoria del `034` sin mandatario (pág. 301).
#[must_use]
pub fn nota_tacita(
    numero_recibo: &str,
    cude_recibo: &str,
    razon_social_adquirente: &str,
    nit_adquirente: &str,
) -> String {
    format!(
        "Manifiesto bajo la gravedad de juramento que transcurridos 3 días hábiles contados desde la creación del Recibo de bienes y servicios {numero_recibo} con CUDE {cude_recibo}, el adquirente {razon_social_adquirente} identificado con NIT {nit_adquirente} no manifestó expresamente la aceptación o rechazo de la referida factura, ni reclamó en contra de su contenido."
    )
}

fn agencia() -> [(&'static str, &'static str); 2] {
    [
        ("schemeAgencyID", AGENCIA_ID),
        ("schemeAgencyName", AGENCIA),
    ]
}

fn extensiones(e: &mut Escritor, d: &DatosEvento, ssc: &str) -> R {
    let ag = agencia();
    e.abrir("ext:UBLExtensions", &[])?;
    e.abrir("ext:UBLExtension", &[])?;
    e.abrir("ext:ExtensionContent", &[])?;
    e.abrir("sts:DianExtensions", &[])?;
    e.abrir("sts:InvoiceSource", &[])?;
    e.hoja_con(
        "cbc:IdentificationCode",
        &[
            ("listAgencyID", "6"),
            (
                "listAgencyName",
                "United Nations Economic Commission for Europe",
            ),
            (
                "listSchemeURI",
                "urn:oasis:names:specification:ubl:codelist:gc:CountryIdentificationCode-2.1",
            ),
        ],
        "CO",
    )?;
    e.cerrar("sts:InvoiceSource")?;
    e.abrir("sts:SoftwareProvider", &[])?;
    let dv = d.proveedor.dv().map(|v| v.to_string()).unwrap_or_default();
    e.hoja_con(
        "sts:ProviderID",
        &[ag[0], ag[1], ("schemeID", &dv), ("schemeName", "31")],
        d.proveedor.numero(),
    )?;
    e.hoja_con("sts:SoftwareID", &ag, &d.software_id)?;
    e.cerrar("sts:SoftwareProvider")?;
    e.hoja_con("sts:SoftwareSecurityCode", &ag, ssc)?;
    e.abrir("sts:AuthorizationProvider", &[])?;
    e.hoja_con(
        "sts:AuthorizationProviderID",
        &[ag[0], ag[1], ("schemeID", DV_DIAN), ("schemeName", "31")],
        NIT_DIAN,
    )?;
    e.cerrar("sts:AuthorizationProvider")?;
    // AAB36: URL con el CUFE del documento referenciado.
    let qr = format!("{}{}", d.ambiente.url_qr(), d.referencia.cufe.as_str());
    e.hoja("sts:QRCode", &qr)?;
    e.cerrar("sts:DianExtensions")?;
    e.cerrar("ext:ExtensionContent")?;
    e.cerrar("ext:UBLExtension")?;
    e.abrir("ext:UBLExtension", &[])?;
    e.vacio("ext:ExtensionContent")?;
    e.cerrar("ext:UBLExtension")?;
    e.cerrar("ext:UBLExtensions")
}

fn parte(e: &mut Escritor, rol: &'static str, p: &ParteEvento) -> R {
    let ag = agencia();
    let dv = p.identificacion.dv().map(|v| v.to_string());
    let mut attrs = vec![
        ag[0],
        ag[1],
        ("schemeName", p.identificacion.tipo().as_code()),
        ("schemeVersionID", p.tipo_organizacion.as_code()),
    ];
    if let Some(dv) = dv.as_deref() {
        attrs.push(("schemeID", dv));
    }
    e.abrir(rol, &[])?;
    e.abrir("cac:PartyTaxScheme", &[])?;
    e.hoja("cbc:RegistrationName", &p.razon_social)?;
    e.hoja_con("cbc:CompanyID", &attrs, p.identificacion.numero())?;
    e.abrir("cac:TaxScheme", &[])?;
    e.hoja("cbc:ID", "01")?;
    e.hoja("cbc:Name", "IVA")?;
    e.cerrar("cac:TaxScheme")?;
    e.cerrar("cac:PartyTaxScheme")?;
    e.cerrar(rol)
}

fn persona(e: &mut Escritor, p: &PersonaEvento) -> R {
    let dv = p.identificacion.dv().map(|v| v.to_string());
    let mut attrs = vec![("schemeName", p.identificacion.tipo().as_code())];
    if let Some(dv) = dv.as_deref() {
        attrs.push(("schemeID", dv));
    }
    e.abrir("cac:IssuerParty", &[])?;
    e.abrir("cac:Person", &[])?;
    e.hoja_con("cbc:ID", &attrs, p.identificacion.numero())?;
    e.hoja("cbc:FirstName", &p.nombres)?;
    e.hoja("cbc:FamilyName", &p.apellidos)?;
    if let Some(c) = p.cargo.as_deref().filter(|c| !c.trim().is_empty()) {
        e.hoja("cbc:JobTitle", c)?;
    }
    if let Some(a) = p.area.as_deref().filter(|a| !a.trim().is_empty()) {
        e.hoja("cbc:OrganizationDepartment", a)?;
    }
    e.cerrar("cac:Person")?;
    e.cerrar("cac:IssuerParty")
}

fn validar(d: &DatosEvento) -> Result<(), ErrorUbl> {
    if d.tipo.requiere_persona() && d.persona.is_none() {
        return Err(ErrorUbl::CampoInvalido {
            campo: "cac:IssuerParty/cac:Person",
        });
    }
    if (d.tipo == TipoEvento::Reclamo) != d.concepto.is_some() {
        return Err(ErrorUbl::CampoInvalido {
            campo: "cbc:ResponseCode/@listID",
        });
    }
    if d.tipo == TipoEvento::AceptacionTacita && d.notas.iter().all(|n| n.trim().is_empty()) {
        return Err(ErrorUbl::CampoInvalido { campo: "cbc:Note" });
    }
    Ok(())
}

/// Genera el evento sin firmar y su CUDE. Firmar con
/// [`XmlGenerado::firmar`] (rol `supplier`, fecha = `IssueDate`).
///
/// # Errors
/// [`ErrorUbl`] si falta un dato obligatorio del evento.
pub fn generar_evento(d: &DatosEvento, pin: &PinSoftware) -> Result<XmlGenerado, ErrorUbl> {
    validar(d)?;
    let datos = DatosCudeEvento {
        numero: &d.numero,
        emision: d.emision,
        nit_emisor: d.emisor.identificacion.numero(),
        doc_receptor: d.receptor.identificacion.numero(),
        codigo_respuesta: d.tipo.codigo(),
        id_referencia: &d.referencia.numero,
        tipo_referencia: &d.referencia.tipo_documento,
    };
    let cude = cude_evento(&datos, pin)?;
    let ssc = software_security_code(&d.software_id, pin, &d.numero)?;
    let mut e = Escritor::nuevo(8_192);
    e.declaracion()?;
    e.abrir(
        "ApplicationResponse",
        &[
            ("xmlns", NS_APPLICATION_RESPONSE),
            (
                "xmlns:cac",
                "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2",
            ),
            (
                "xmlns:cbc",
                "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2",
            ),
            ("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#"),
            (
                "xmlns:ext",
                "urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2",
            ),
            ("xmlns:sts", "dian:gov:co:facturaelectronica:Structures-2-1"),
            ("xmlns:xades", "http://uri.etsi.org/01903/v1.3.2#"),
            ("xmlns:xades141", "http://uri.etsi.org/01903/v1.4.1#"),
        ],
    )?;
    extensiones(&mut e, d, &ssc)?;
    e.hoja("cbc:UBLVersionID", "UBL 2.1")?;
    e.hoja("cbc:CustomizationID", CUSTOMIZATION_EVENTO)?;
    e.hoja("cbc:ProfileID", PERFIL_EVENTO)?;
    e.hoja("cbc:ProfileExecutionID", d.ambiente.as_code())?;
    e.hoja("cbc:ID", &d.numero)?;
    e.hoja_con(
        "cbc:UUID",
        &[
            ("schemeID", d.ambiente.as_code()),
            ("schemeName", ESQUEMA_CUDE),
        ],
        cude.as_str(),
    )?;
    e.hoja("cbc:IssueDate", &texto_fecha(d.emision.fecha()))?;
    e.hoja("cbc:IssueTime", &texto_hora(d.emision))?;
    for n in d.notas.iter().filter(|n| !n.trim().is_empty()) {
        e.hoja("cbc:Note", n)?;
    }
    parte(&mut e, "cac:SenderParty", &d.emisor)?;
    parte(&mut e, "cac:ReceiverParty", &d.receptor)?;
    e.abrir("cac:DocumentResponse", &[])?;
    e.abrir("cac:Response", &[])?;
    match d.concepto {
        Some(c) => e.hoja_con(
            "cbc:ResponseCode",
            &[("listID", c.codigo()), ("name", c.nombre())],
            d.tipo.codigo(),
        )?,
        None => e.hoja("cbc:ResponseCode", d.tipo.codigo())?,
    }
    e.hoja("cbc:Description", d.tipo.descripcion())?;
    e.cerrar("cac:Response")?;
    e.abrir("cac:DocumentReference", &[])?;
    e.hoja("cbc:ID", &d.referencia.numero)?;
    e.hoja_con(
        "cbc:UUID",
        &[("schemeName", "CUFE-SHA384")],
        d.referencia.cufe.as_str(),
    )?;
    e.hoja("cbc:DocumentTypeCode", &d.referencia.tipo_documento)?;
    e.cerrar("cac:DocumentReference")?;
    if let Some(p) = &d.persona {
        persona(&mut e, p)?;
    }
    e.cerrar("cac:DocumentResponse")?;
    e.cerrar("ApplicationResponse")?;
    Ok(XmlGenerado::desde_partes(
        e.en_bytes(),
        cude,
        d.emision.fecha(),
    ))
}

/// Evento leído de un XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoLeido {
    /// Tipo.
    pub tipo: TipoEvento,
    /// Concepto (`031`).
    pub concepto: Option<ConceptoReclamo>,
    /// `cbc:ID`.
    pub numero: String,
    /// `cbc:UUID`.
    pub cude: String,
    /// `ProfileExecutionID`.
    pub ambiente: Ambiente,
    /// `IssueDate` + `IssueTime`.
    pub emision: OffsetDateTime,
    /// `SenderParty` CompanyID.
    pub nit_emisor: String,
    /// `SenderParty` CompanyID `@schemeName` (tipo de documento).
    pub esquema_emisor: Option<String>,
    /// `ReceiverParty` CompanyID.
    pub doc_receptor: String,
    /// `DocumentReference/cbc:ID`.
    pub id_referencia: String,
    /// `DocumentReference/cbc:UUID`.
    pub cufe_referencia: String,
    /// `DocumentReference/cbc:DocumentTypeCode`.
    pub tipo_referencia: String,
}

fn falta(campo: &'static str) -> ErrorVerificacion {
    ErrorVerificacion::CampoFaltante { campo }
}

fn texto<'a>(n: &'a Nodo, r: &[&str], campo: &'static str) -> Result<&'a str, ErrorVerificacion> {
    n.texto_en(r)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| falta(campo))
}

fn hex96(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Lee un evento RADIAN (sin DTD ni entidades, máximo [`MAX_EVENTO`]).
///
/// # Errors
/// [`ErrorVerificacion`] si no es un `ApplicationResponse` de evento.
pub fn leer_evento(xml: &[u8]) -> Result<EventoLeido, ErrorVerificacion> {
    let t = std::str::from_utf8(xml)
        .map_err(|_| ErrorVerificacion::Lectura(crate::ErrorLectura::MalFormado("UTF-8".into())))?;
    let r = leer_con(
        t,
        &Limites {
            max_bytes: MAX_EVENTO,
            ..Limites::default()
        },
    )?;
    if r.nombre != "ApplicationResponse" {
        return Err(ErrorVerificacion::RaizDesconocida);
    }
    let codigo = texto(
        &r,
        &["DocumentResponse", "Response", "ResponseCode"],
        "ResponseCode",
    )?;
    let tipo = TipoEvento::desde_codigo(codigo).ok_or(ErrorVerificacion::CampoInvalido {
        campo: "ResponseCode",
    })?;
    let concepto = match r
        .ruta(&["DocumentResponse", "Response", "ResponseCode"])
        .and_then(|n| n.atributo("listID"))
    {
        Some(c) if tipo == TipoEvento::Reclamo => Some(
            ConceptoReclamo::desde_codigo(c)
                .ok_or(ErrorVerificacion::CampoInvalido { campo: "listID" })?,
        ),
        _ if tipo == TipoEvento::Reclamo => return Err(falta("listID")),
        _ => None,
    };
    let ambiente =
        Ambiente::desde_codigo(texto(&r, &["ProfileExecutionID"], "ProfileExecutionID")?).ok_or(
            ErrorVerificacion::CampoInvalido {
                campo: "ProfileExecutionID",
            },
        )?;
    let uuid = r.ruta(&["UUID"]).ok_or_else(|| falta("UUID"))?;
    if uuid.atributo("schemeID") != Some(ambiente.as_code()) {
        return Err(ErrorVerificacion::AmbienteInconsistente);
    }
    if uuid.atributo("schemeName") != Some(ESQUEMA_CUDE) {
        return Err(ErrorVerificacion::CampoInvalido {
            campo: "UUID/@schemeName",
        });
    }
    let cude = uuid.texto.clone();
    if !hex96(&cude) {
        return Err(ErrorVerificacion::CampoInvalido { campo: "UUID" });
    }
    let f = texto(&r, &["IssueDate"], "IssueDate")?;
    let h = texto(&r, &["IssueTime"], "IssueTime")?;
    let emision = instante(f, h).ok_or(ErrorVerificacion::CampoInvalido { campo: "IssueTime" })?;
    let cufe_ref = texto(
        &r,
        &["DocumentResponse", "DocumentReference", "UUID"],
        "DocumentReference/UUID",
    )?;
    if !hex96(cufe_ref) {
        return Err(ErrorVerificacion::CampoInvalido {
            campo: "DocumentReference/UUID",
        });
    }
    Ok(EventoLeido {
        tipo,
        concepto,
        numero: texto(&r, &["ID"], "ID")?.to_owned(),
        cude,
        ambiente,
        emision,
        nit_emisor: texto(
            &r,
            &["SenderParty", "PartyTaxScheme", "CompanyID"],
            "SenderParty",
        )?
        .to_owned(),
        esquema_emisor: r
            .ruta(&["SenderParty", "PartyTaxScheme", "CompanyID"])
            .and_then(|n| n.atributo("schemeName"))
            .map(str::to_owned),
        doc_receptor: texto(
            &r,
            &["ReceiverParty", "PartyTaxScheme", "CompanyID"],
            "ReceiverParty",
        )?
        .to_owned(),
        id_referencia: texto(
            &r,
            &["DocumentResponse", "DocumentReference", "ID"],
            "DocumentReference/ID",
        )?
        .to_owned(),
        cufe_referencia: cufe_ref.to_owned(),
        tipo_referencia: texto(
            &r,
            &["DocumentResponse", "DocumentReference", "DocumentTypeCode"],
            "DocumentTypeCode",
        )?
        .to_owned(),
    })
}

/// `AAAA-MM-DD` + `HH:MM:SS-05:00`.
fn instante(f: &str, h: &str) -> Option<OffsetDateTime> {
    let fecha = time::Date::parse(
        f,
        &time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()?;
    let hora = time::Time::parse(
        h.get(..8)?,
        &time::macros::format_description!("[hour]:[minute]:[second]"),
    )
    .ok()?;
    let off = time::UtcOffset::parse(
        h.get(8..)?,
        &time::macros::format_description!("[offset_hour sign:mandatory]:[offset_minute]"),
    )
    .ok()?;
    Some(time::PrimitiveDateTime::new(fecha, hora).assume_offset(off))
}

/// Recalcula el CUDE de un evento con el PIN y lo compara con `cbc:UUID`.
///
/// # Errors
/// [`ErrorVerificacion::NoCoincide`] si difiere.
pub fn verificar_cude_evento(
    xml: &[u8],
    pin: &PinSoftware,
) -> Result<EventoLeido, ErrorVerificacion> {
    let ev = leer_evento(xml)?;
    let emision = FechaHora::nueva(ev.emision)
        .map_err(|_| ErrorVerificacion::CampoInvalido { campo: "IssueTime" })?;
    let calculado = cude_evento(
        &DatosCudeEvento {
            numero: &ev.numero,
            emision,
            nit_emisor: &ev.nit_emisor,
            doc_receptor: &ev.doc_receptor,
            codigo_respuesta: ev.tipo.codigo(),
            id_referencia: &ev.id_referencia,
            tipo_referencia: &ev.tipo_referencia,
        },
        pin,
    )?;
    if calculado.as_str() != ev.cude {
        return Err(ErrorVerificacion::NoCoincide {
            declarado: ev.cude.clone(),
            calculado: calculado.as_str().to_owned(),
        });
    }
    Ok(ev)
}
