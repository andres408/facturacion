//! Buzón de recepción: análisis de un `AttachedDocument` recibido de un
//! proveedor (§9.2, pág. 636-638; contenedor §6.4, pág. 255-270).
//!
//! [`analizar_attached`] comprueba la **estructura** y la consistencia:
//!
//! - raíz `AttachedDocument` con exactamente dos CDATA: la factura
//!   (`Invoice`) y el `ApplicationResponse` de la DIAN;
//! - CUFE de la factura: 96 hex, `@schemeName` `CUFE-SHA384` (o
//!   `CUDE-SHA384` en contingencia 03) y `@schemeID` = `ProfileExecutionID`;
//! - el mismo CUFE en `ParentDocumentLineReference/DocumentReference/UUID`
//!   del contenedor y en `DocumentResponse/DocumentReference/UUID` del AR;
//! - el AR dice `ResponseCode` `02` (validado).
//!
//! **No** recalcula el CUFE: exige la clave técnica del rango del
//! proveedor, que solo conocen él y la DIAN. Lo sustituyen la firma
//! XAdES de la factura (la verifica quien llama, con sus anclas), estas
//! comprobaciones de consistencia y la consulta `GetStatus(CUFE)` a la DIAN
//! que hace el worker antes de dar el documento por válido.

use time::OffsetDateTime;

use crate::attached::{MAX_CONTENIDO, contenidos, leer_validacion};
use crate::leer::{Limites, Nodo, leer_con};

/// Tamaño máximo del contenedor (dos documentos de hasta
/// [`MAX_CONTENIDO`] más el sobre).
pub const MAX_ATTACHED: usize = 2 * MAX_CONTENIDO + 256 * 1024;

/// Motivo de rechazo de un documento recibido.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorRecepcion {
    /// No es XML legible (DTD, entidades, tamaño, mal formado).
    #[error("XML ilegible: {0}")]
    Lectura(String),
    /// Estructura inesperada o campo faltante.
    #[error("estructura inválida: {0}")]
    Estructura(&'static str),
    /// Los CUFE del contenedor, la factura y el AR no coinciden.
    #[error("el CUFE no coincide entre la factura, el contenedor y la respuesta de la DIAN")]
    CufeInconsistente,
    /// La respuesta de la DIAN no es `02`.
    #[error("la factura no está validada por la DIAN (código {0})")]
    NoValidada(String),
}

/// Factura recibida, ya analizada.
#[derive(Clone, PartialEq, Eq)]
pub struct FacturaRecibida {
    /// CUFE (`cbc:UUID`).
    pub cufe: String,
    /// `cbc:ID`.
    pub numero: String,
    /// `cbc:InvoiceTypeCode`.
    pub tipo_documento: String,
    /// `cbc:ProfileExecutionID`.
    pub ambiente: String,
    /// `IssueDate` + `IssueTime`.
    pub emitida_en: OffsetDateTime,
    /// NIT (u otro documento) del proveedor (`AccountingSupplierParty`).
    pub nit_proveedor: String,
    /// `CompanyID/@schemeName` del proveedor (tipo de documento; `31` NIT).
    pub tipo_doc_proveedor: String,
    /// `CompanyID/@schemeID` del proveedor (DV del NIT).
    pub dv_proveedor: Option<String>,
    /// `AdditionalAccountID` del proveedor (tipo de persona: `1` jurídica,
    /// `2` natural).
    pub tipo_org_proveedor: String,
    /// Razón social del proveedor.
    pub razon_social_proveedor: String,
    /// Identificación del adquirente (`AccountingCustomerParty`).
    pub doc_adquirente: String,
    /// `cac:PaymentMeans/cbc:ID` (`1` contado, `2` crédito).
    pub forma_pago: Option<String>,
    /// `LegalMonetaryTotal/PayableAmount` (texto tal cual).
    pub valor_total: String,
    /// Moneda.
    pub moneda: String,
    /// Factura firmada (bytes exactos del CDATA).
    pub xml_factura: Vec<u8>,
    /// `ApplicationResponse` de la DIAN (bytes exactos del CDATA).
    pub ar_dian: Vec<u8>,
}

impl std::fmt::Debug for FacturaRecibida {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FacturaRecibida")
            .field("cufe", &self.cufe)
            .field("nit_proveedor", &self.nit_proveedor)
            .finish_non_exhaustive()
    }
}

fn leer(xml: &[u8], max: usize) -> Result<Nodo, ErrorRecepcion> {
    let t = std::str::from_utf8(xml).map_err(|_| ErrorRecepcion::Lectura("UTF-8".into()))?;
    leer_con(
        t,
        &Limites {
            max_bytes: max,
            ..Limites::default()
        },
    )
    .map_err(|e| ErrorRecepcion::Lectura(e.to_string()))
}

fn texto<'a>(n: &'a Nodo, r: &[&str], campo: &'static str) -> Result<&'a str, ErrorRecepcion> {
    n.texto_en(r)
        .filter(|t| !t.is_empty())
        .ok_or(ErrorRecepcion::Estructura(campo))
}

fn hex96(s: &str) -> bool {
    s.len() == 96
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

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

/// Valor máximo de `numeric(20,2)` (18 enteros).
const MAX_ENTEROS: u32 = 18;

fn alfanumerico(s: &str, max: usize, extra: &[u8]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

impl FacturaRecibida {
    /// Valida los campos de terceros que se guardan (mismos límites que los
    /// `CHECK` de `documentos_recibidos`): un dato fuera de rango es un
    /// rechazo del documento (422), no un error interno.
    ///
    /// - `numero`: 1-50 de `[A-Za-z0-9_-]` (como AAD05 para los eventos);
    /// - `tipo_documento`: 2 dígitos;
    /// - proveedor: tipo de documento de 2 dígitos; con `31` (NIT), solo
    ///   dígitos (3-15, sin guion) y DV correcto si lo trae; si no, 1-20
    ///   alfanuméricos; tipo de persona `1` o `2`; razón social 1-450
    ///   (AAF03);
    /// - forma de pago `1`/`2` o ausente; moneda ISO de 3 letras;
    /// - `PayableAmount` decimal no negativo dentro de `numeric(20,2)`.
    ///
    /// # Errors
    /// [`ErrorRecepcion::Estructura`] con el campo.
    pub fn validar_campos(&self) -> Result<rust_decimal::Decimal, ErrorRecepcion> {
        let e = ErrorRecepcion::Estructura;
        if !alfanumerico(&self.numero, 50, b"_-") {
            return Err(e("cbc:ID de la factura (1-50 alfanuméricos)"));
        }
        if self.tipo_documento.len() != 2
            || !self.tipo_documento.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(e("InvoiceTypeCode"));
        }
        if self.tipo_doc_proveedor.len() != 2
            || !self.tipo_doc_proveedor.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(e("tipo de documento del proveedor"));
        }
        if self.tipo_doc_proveedor == "31" {
            if !(3..=15).contains(&self.nit_proveedor.len())
                || !self.nit_proveedor.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(e("NIT del proveedor (solo dígitos, sin DV ni guion)"));
            }
            if let Some(dv) = &self.dv_proveedor
                && fe_domain::calcular_dv(&self.nit_proveedor).map(|d| d.to_string())
                    != Some(dv.clone())
            {
                return Err(e("DV del NIT del proveedor"));
            }
        } else if !alfanumerico(&self.nit_proveedor, 20, b"") {
            return Err(e("documento del proveedor"));
        }
        if !matches!(self.tipo_org_proveedor.as_str(), "1" | "2") {
            return Err(e("AdditionalAccountID del proveedor"));
        }
        let n = self.razon_social_proveedor.chars().count();
        if n == 0 || n > 450 {
            return Err(e("razón social del proveedor (1-450)"));
        }
        if self.doc_adquirente.is_empty() || self.doc_adquirente.len() > 20 {
            return Err(e("AccountingCustomerParty/CompanyID"));
        }
        if self
            .forma_pago
            .as_deref()
            .is_some_and(|f| !matches!(f, "1" | "2"))
        {
            return Err(e("PaymentMeans/ID"));
        }
        if self.moneda.len() != 3 || !self.moneda.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(e("currencyID"));
        }
        let v: rust_decimal::Decimal = self
            .valor_total
            .trim()
            .parse()
            .map_err(|_| e("PayableAmount"))?;
        let tope = rust_decimal::Decimal::from(10u64.pow(MAX_ENTEROS));
        if v.is_sign_negative() || v >= tope {
            return Err(e("PayableAmount fuera de rango"));
        }
        Ok(v.round_dp_with_strategy(2, rust_decimal::RoundingStrategy::MidpointAwayFromZero))
    }
}

/// Compara la factura recibida con la que devuelve la DIAN
/// (`GetXmlByDocumentKey`, §7.14, pág. 353-354).
///
/// Iguales byte a byte, o, si la DIAN la devuelve re-serializada (p. ej.
/// otra declaración XML), por contenido firmado: misma raíz y mismo CUFE,
/// y el digest del documento **recalculado en ambas**
/// ([`fe_crypto::xades::digest_documento`]: C14N inclusiva sin la única
/// firma, que debe estar en `/*/ext:UBLExtensions/ext:UBLExtension/
/// ext:ExtensionContent/ds:Signature`) debe coincidir. No se lee ningún
/// `DigestValue` declarado: un `ds:Reference URI=""` de señuelo en otra
/// extensión es contenido y cambia el digest. Para la recibida, ese digest
/// es el que validó su firma al recibirla (mismos bytes, comprobados con
/// su SHA-256); para la copia de la DIAN no se confía en lo que declare.
///
/// # Errors
/// Motivo (código corto) si no son el mismo documento.
pub fn mismo_documento(recibida: &[u8], dian: &[u8]) -> Result<(), &'static str> {
    use fe_crypto::xades::{DIGEST_SHA256, digest_documento};
    if recibida == dian {
        return Ok(());
    }
    let a = leer(recibida, MAX_CONTENIDO).map_err(|_| "recibida-ilegible")?;
    let b = leer(dian, MAX_CONTENIDO).map_err(|_| "dian-ilegible")?;
    // Redundante con el digest (que cubre la raíz y el UUID), pero se
    // conserva a propósito: es barato, evita canonicalizar dos documentos
    // que ya difieren y da un motivo más preciso (`cufe-distinto`) para la
    // auditoría y el operador.
    if a.nombre != b.nombre || a.texto_en(&["UUID"]) != b.texto_en(&["UUID"]) {
        return Err("cufe-distinto");
    }
    let da = digest_documento(recibida, DIGEST_SHA256).map_err(|_| "recibida-sin-firma")?;
    let db = digest_documento(dian, DIGEST_SHA256).map_err(|_| "dian-sin-firma")?;
    if da == db {
        Ok(())
    } else {
        Err("contenido-distinto")
    }
}

/// Analiza un `AttachedDocument` recibido (ver el módulo).
///
/// # Errors
/// [`ErrorRecepcion`].
pub fn analizar_attached(ad: &[u8]) -> Result<FacturaRecibida, ErrorRecepcion> {
    let raiz = leer(ad, MAX_ATTACHED)?;
    if raiz.nombre != "AttachedDocument" {
        return Err(ErrorRecepcion::Estructura("raíz AttachedDocument"));
    }
    let (xml, ar) = contenidos(ad).map_err(|_| ErrorRecepcion::Estructura("dos CDATA"))?;
    let f = leer(&xml, MAX_CONTENIDO)?;
    if f.nombre != "Invoice" {
        return Err(ErrorRecepcion::Estructura("la factura debe ser Invoice"));
    }
    let uuid = f
        .ruta(&["UUID"])
        .ok_or(ErrorRecepcion::Estructura("UUID"))?;
    let cufe = uuid.texto.clone();
    let ambiente = texto(&f, &["ProfileExecutionID"], "ProfileExecutionID")?.to_owned();
    if !hex96(&cufe)
        || !matches!(
            uuid.atributo("schemeName"),
            Some("CUFE-SHA384" | "CUDE-SHA384")
        )
        || uuid.atributo("schemeID") != Some(ambiente.as_str())
    {
        return Err(ErrorRecepcion::Estructura("UUID de la factura"));
    }
    let en_contenedor = texto(
        &raiz,
        &["ParentDocumentLineReference", "DocumentReference", "UUID"],
        "ParentDocumentLineReference/UUID",
    )?;
    let v = leer_validacion(&ar).map_err(|_| ErrorRecepcion::Estructura("ApplicationResponse"))?;
    if en_contenedor != cufe || v.uuid.as_deref() != Some(cufe.as_str()) {
        return Err(ErrorRecepcion::CufeInconsistente);
    }
    if v.codigo != "02" {
        return Err(ErrorRecepcion::NoValidada(
            v.codigo.chars().take(8).collect(),
        ));
    }
    let fecha = texto(&f, &["IssueDate"], "IssueDate")?;
    let hora = texto(&f, &["IssueTime"], "IssueTime")?;
    let total = f
        .ruta(&["LegalMonetaryTotal", "PayableAmount"])
        .ok_or(ErrorRecepcion::Estructura("PayableAmount"))?;
    Ok(FacturaRecibida {
        numero: texto(&f, &["ID"], "ID")?.to_owned(),
        tipo_documento: texto(&f, &["InvoiceTypeCode"], "InvoiceTypeCode")?.to_owned(),
        ambiente,
        emitida_en: instante(fecha, hora).ok_or(ErrorRecepcion::Estructura("IssueTime"))?,
        nit_proveedor: texto(
            &f,
            &[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ],
            "AccountingSupplierParty/CompanyID",
        )?
        .to_owned(),
        tipo_doc_proveedor: f
            .ruta(&[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ])
            .and_then(|n| n.atributo("schemeName"))
            .ok_or(ErrorRecepcion::Estructura(
                "AccountingSupplierParty/CompanyID/@schemeName",
            ))?
            .to_owned(),
        dv_proveedor: f
            .ruta(&[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ])
            .and_then(|n| n.atributo("schemeID"))
            .map(str::to_owned),
        tipo_org_proveedor: texto(
            &f,
            &["AccountingSupplierParty", "AdditionalAccountID"],
            "AccountingSupplierParty/AdditionalAccountID",
        )?
        .to_owned(),
        razon_social_proveedor: texto(
            &f,
            &[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "RegistrationName",
            ],
            "AccountingSupplierParty/RegistrationName",
        )?
        .to_owned(),
        doc_adquirente: texto(
            &f,
            &[
                "AccountingCustomerParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ],
            "AccountingCustomerParty/CompanyID",
        )?
        .to_owned(),
        forma_pago: f
            .texto_en(&["PaymentMeans", "ID"])
            .filter(|t| !t.is_empty())
            .map(str::to_owned),
        valor_total: total.texto.clone(),
        moneda: total.atributo("currencyID").unwrap_or("COP").to_owned(),
        cufe,
        xml_factura: xml,
        ar_dian: ar,
    })
}
