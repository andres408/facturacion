//! Generador UBL 2.1 (Invoice, CreditNote, DebitNote) en streaming.
//!
//! El generador **no recalcula** nada: todos los valores salen de los getters
//! del documento ya calculado por `fe-domain` (incluida la `BaseAmount` de
//! cada descuento o cargo, `bases_descuentos_cargos`). La única cifra que
//! arma es informativa y no entra en ningún total: el
//! `MultiplierFactorNumeric` de un descuento o cargo de **valor fijo**.

use fe_crypto::{
    ClaveTecnica, DatosCufe, PinSoftware, cude, cufe, software_security_code, texto_fecha,
    texto_hora,
};
use fe_crypto::{ErrorFirma, ModoDigest, OpcionesFirma, Signer};
use fe_domain::catalogos::{Moneda, TipoDocumentoIdentidad, TipoFactura, Tributo};
use fe_domain::{
    Cufe, DescuentoCargo, Direccion, Documento, Encabezado, Factura, Linea, NotaCredito,
    NotaDebito, ReferenciaFactura, Subtotal, Tarifa, Tercero, ValorDescuentoCargo, redondear,
};
use rust_decimal::Decimal;
use time::Date;

use crate::contexto::{ContextoEmision, Periodo};
use crate::error::ErrorUbl;
use crate::escritor::{Escritor, R, decimal_min2};
use crate::verificar::{ESQUEMA_CUDE, ESQUEMA_CUFE};

/// `@schemeAgencyID` de la DIAN.
pub(crate) const AGENCIA_ID: &str = "195";
/// `@schemeAgencyName` de la DIAN.
pub(crate) const AGENCIA: &str = "CO, DIAN (Dirección de Impuestos y Aduanas Nacionales)";
/// `sts:AuthorizationProviderID`: NIT de la DIAN (FAB31) y su DV (FAB34).
pub(crate) const NIT_DIAN: &str = "800197268";
pub(crate) const DV_DIAN: &str = "4";

/// Bytes exactos de la ranura reservada para la firma: el `ExtensionContent`
/// vacío del **segundo** `ext:UBLExtension`. La Fase 3 inserta ahí el
/// `ds:Signature`.
///
/// **Nada debe modificar el XML después de firmarlo**: ni reindentar, ni
/// cambiar prefijos, ni reordenar atributos. Cualquier cambio invalida la
/// firma (y un cambio en los totales invalida además el CUFE).
pub const RANURA_FIRMA: &str = "<ext:ExtensionContent></ext:ExtensionContent>";

/// XML generado y su CUFE/CUDE.
///
/// `Debug` no muestra el XML (trae datos personales del adquirente).
#[derive(Clone, PartialEq, Eq)]
pub struct XmlGenerado {
    xml: Vec<u8>,
    cufe: Cufe,
    emision: Date,
}

impl XmlGenerado {
    pub(crate) fn desde_partes(xml: Vec<u8>, cufe: Cufe, emision: Date) -> Self {
        Self { xml, cufe, emision }
    }

    /// XML UTF-8 sin firmar.
    #[must_use]
    pub fn xml(&self) -> &[u8] {
        &self.xml
    }

    /// Consume y devuelve el XML.
    #[must_use]
    pub fn into_xml(self) -> Vec<u8> {
        self.xml
    }

    /// CUFE/CUDE escrito en `cbc:UUID` y en `sts:QRCode`.
    #[must_use]
    pub fn cufe(&self) -> &Cufe {
        &self.cufe
    }

    /// Posición (en bytes) donde se inserta `ds:Signature`: justo después
    /// de `<ext:ExtensionContent>` en la [`RANURA_FIRMA`].
    #[must_use]
    pub fn posicion_firma(&self) -> Option<usize> {
        let r = RANURA_FIRMA.as_bytes();
        self.xml
            .windows(r.len())
            .position(|w| w == r)
            .map(|p| p.saturating_add("<ext:ExtensionContent>".len()))
    }

    /// `cbc:IssueDate`.
    #[must_use]
    pub fn fecha_emision(&self) -> Date {
        self.emision
    }

    /// Firma el documento (XAdES-EPES, [`fe_crypto::xades`]) insertando el
    /// `ds:Signature` en la ranura con un *splice* de bytes, sin volver a
    /// serializar. Exige que la fecha de la firma (en `-05:00`) sea
    /// `cbc:IssueDate` (FAD09e / CAD09e).
    ///
    /// Como el generador emite XML canónico, el digest del documento se
    /// calcula sobre los bytes ([`ModoDigest::BytesCanonicos`]), sin
    /// canonicalizar de nuevo. **Bloqueante** (CPU y el firmador): desde
    /// `tokio` use [`XmlGenerado::firmar_async`].
    ///
    /// # Errors
    /// [`ErrorFirma`].
    pub fn firmar(
        &self,
        firmador: &dyn Signer,
        opciones: &OpcionesFirma,
    ) -> Result<XmlFirmado, ErrorFirma> {
        let pos = self.posicion_firma().ok_or(ErrorFirma::Ranura)?;
        let opciones = OpcionesFirma {
            modo: ModoDigest::BytesCanonicos,
            ..opciones.clone()
        };
        let xml =
            fe_crypto::firmar_enveloped(&self.xml, pos, Some(self.emision), firmador, &opciones)?;
        Ok(XmlFirmado {
            xml,
            cufe: self.cufe.clone(),
        })
    }

    /// [`XmlGenerado::firmar`] en el pool bloqueante de `tokio`.
    ///
    /// # Errors
    /// [`ErrorFirma`]; [`ErrorFirma::Tarea`] si la tarea se cancela.
    pub async fn firmar_async(
        self,
        firmador: std::sync::Arc<dyn Signer>,
        opciones: OpcionesFirma,
    ) -> Result<XmlFirmado, ErrorFirma> {
        tokio::task::spawn_blocking(move || self.firmar(firmador.as_ref(), &opciones))
            .await
            .map_err(|_| ErrorFirma::Tarea)?
    }
}

/// XML firmado y su CUFE/CUDE. **Nada debe modificarlo**: ni reindentar, ni
/// cambiar prefijos, ni reordenar atributos.
///
/// `Debug` no muestra el XML.
#[derive(Clone, PartialEq, Eq)]
pub struct XmlFirmado {
    xml: Vec<u8>,
    cufe: Cufe,
}

impl XmlFirmado {
    /// XML UTF-8 firmado.
    #[must_use]
    pub fn xml(&self) -> &[u8] {
        &self.xml
    }

    /// Consume y devuelve el XML.
    #[must_use]
    pub fn into_xml(self) -> Vec<u8> {
        self.xml
    }

    /// CUFE/CUDE.
    #[must_use]
    pub fn cufe(&self) -> &Cufe {
        &self.cufe
    }
}

impl std::fmt::Debug for XmlFirmado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmlFirmado")
            .field("cufe", &self.cufe)
            .field("bytes", &self.xml.len())
            .finish()
    }
}

impl std::fmt::Debug for XmlGenerado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmlGenerado")
            .field("cufe", &self.cufe)
            .field("bytes", &self.xml.len())
            .finish()
    }
}

/// Clase de documento con los datos propios de cada una.
enum Clase<'a> {
    Factura(&'a Factura),
    NotaCredito(&'a NotaCredito),
    NotaDebito(&'a NotaDebito),
}

/// Secreto para el CUFE (clave técnica) o el CUDE (PIN).
enum Secreto<'a> {
    Clave(&'a ClaveTecnica),
    Pin,
}

struct Doc<'a> {
    clase: Clase<'a>,
    enc: &'a Encabezado,
    doc: &'a Documento,
    ctx: &'a ContextoEmision,
    pin: &'a PinSoftware,
    moneda: &'static str,
    /// Tipo 03: factura de talonario original si no es este documento.
    talonario: Option<&'a TalonarioOriginal>,
}

impl Doc<'_> {
    fn raiz(&self) -> &'static str {
        match self.clase {
            Clase::Factura(_) => "Invoice",
            Clase::NotaCredito(_) => "CreditNote",
            Clase::NotaDebito(_) => "DebitNote",
        }
    }

    fn espacio_nombres(&self) -> &'static str {
        match self.clase {
            Clase::Factura(_) => "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2",
            Clase::NotaCredito(_) => "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2",
            Clase::NotaDebito(_) => "urn:oasis:names:specification:ubl:schema:xsd:DebitNote-2",
        }
    }

    /// `cbc:ProfileID` (FAD03, CAD03, DAD03).
    fn perfil(&self) -> &'static str {
        match self.clase {
            Clase::Factura(_) => "DIAN 2.1: Factura Electrónica de Venta",
            Clase::NotaCredito(_) => "DIAN 2.1: Nota Crédito de Factura Electrónica de Venta",
            Clase::NotaDebito(_) => "DIAN 2.1: Nota Débito de Factura Electrónica de Venta",
        }
    }

    fn customization(&self) -> &'static str {
        match self.clase {
            Clase::Factura(f) => f.operacion().as_code(),
            Clase::NotaCredito(n) => n.operacion().as_code(),
            Clase::NotaDebito(n) => n.operacion().as_code(),
        }
    }

    fn referencia(&self) -> Option<&ReferenciaFactura> {
        match self.clase {
            Clase::Factura(_) => None,
            Clase::NotaCredito(n) => n.referencia(),
            Clase::NotaDebito(n) => n.referencia(),
        }
    }

    fn etiqueta_linea(&self) -> (&'static str, &'static str) {
        match self.clase {
            Clase::Factura(_) => ("cac:InvoiceLine", "cbc:InvoicedQuantity"),
            Clase::NotaCredito(_) => ("cac:CreditNoteLine", "cbc:CreditedQuantity"),
            Clase::NotaDebito(_) => ("cac:DebitNoteLine", "cbc:DebitedQuantity"),
        }
    }
}

/// Genera el XML UBL 2.1 de una factura electrónica de venta.
///
/// - CUFE con la clave técnica (§11.2); la factura de contingencia tipo 03
///   usa CUDE con el PIN (§11.4.1, pág. 661-663) y la clave no se usa.
/// - Exige [`ContextoEmision::numeracion`] y que `cbc:ID` sea prefijo +
///   consecutivo dentro del rango (FAD05) y la fecha de emisión dentro de la
///   vigencia.
///
/// # Errors
/// [`ErrorUbl`].
pub fn generar_factura(
    factura: &Factura,
    ctx: &ContextoEmision,
    clave: &ClaveTecnica,
    pin: &PinSoftware,
) -> Result<XmlGenerado, ErrorUbl> {
    let secreto = if factura.tipo() == TipoFactura::Talonario {
        Secreto::Pin
    } else {
        Secreto::Clave(clave)
    };
    generar(
        Doc {
            clase: Clase::Factura(factura),
            enc: factura.encabezado(),
            doc: factura.documento(),
            ctx,
            pin,
            moneda: "",
            talonario: None,
        },
        &secreto,
    )
}

/// Genera la **transcripción** de una factura de talonario expedida en
/// contingencia: factura tipo 03 con CUDE (PIN, sin clave técnica: el rango
/// de contingencia no la tiene, §11.4.1 nota 2, pág. 663) y la numeración
/// de contingencia en el contexto (nota 1, pág. 662).
///
/// El XML lleva `cac:AdditionalDocumentReference` (FAI01-FAI06, pág. 33-34
/// y 388-389): `cbc:ID` = número de la factura de talonario (el mismo
/// consecutivo de contingencia), `cbc:UUID` = su CUDE (`CUDE-SHA384`),
/// `cbc:IssueDate` = fecha de generación de la factura de talonario y
/// `cbc:DocumentTypeCode` = `Talonario` (codificación propia, FAI06).
///
/// # Errors
/// [`ErrorUbl::CampoInvalido`] (`InvoiceTypeCode`) si la factura no es tipo
/// 03; los demás de [`generar_factura`].
pub fn generar_factura_contingencia(
    factura: &Factura,
    ctx: &ContextoEmision,
    pin: &PinSoftware,
) -> Result<XmlGenerado, ErrorUbl> {
    transcribir(factura, ctx, pin, None)
}

/// Factura de talonario que transcribe una factura tipo 03.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TalonarioOriginal {
    /// Número con el que se expidió.
    pub numero: String,
    /// Su CUDE.
    pub cude: Cufe,
    /// Fecha en que se expidió (hora de Colombia).
    pub fecha: time::Date,
}

/// Transcripción **corregida** de una factura de talonario cuya
/// transcripción anterior rechazó la DIAN: número, fecha y CUDE nuevos
/// (FAD09e: la fecha es la de la firma) y `cac:AdditionalDocumentReference`
/// con los datos de la factura original (FAI02-FAI05).
///
/// # Errors
/// Los de [`generar_factura_contingencia`].
pub fn generar_transcripcion_corregida(
    factura: &Factura,
    ctx: &ContextoEmision,
    pin: &PinSoftware,
    original: &TalonarioOriginal,
) -> Result<XmlGenerado, ErrorUbl> {
    transcribir(factura, ctx, pin, Some(original))
}

fn transcribir(
    factura: &Factura,
    ctx: &ContextoEmision,
    pin: &PinSoftware,
    talonario: Option<&TalonarioOriginal>,
) -> Result<XmlGenerado, ErrorUbl> {
    if factura.tipo() != TipoFactura::Talonario {
        return Err(ErrorUbl::CampoInvalido {
            campo: "InvoiceTypeCode",
        });
    }
    generar(
        Doc {
            clase: Clase::Factura(factura),
            enc: factura.encabezado(),
            doc: factura.documento(),
            ctx,
            pin,
            moneda: "",
            talonario,
        },
        &Secreto::Pin,
    )
}

/// Genera el XML UBL 2.1 de una nota crédito (CUDE con el PIN, §11.4.3).
///
/// # Errors
/// [`ErrorUbl`]; en particular [`ErrorUbl::NoRepresentable`] si trae
/// retenciones o anticipos (el esquema `CreditNote` no tiene
/// `WithholdingTaxTotal` ni `PrepaidPayment`) y [`ErrorUbl::PeriodoFaltante`]
/// si es 22 sin [`ContextoEmision::periodo`].
pub fn generar_nota_credito(
    nota: &NotaCredito,
    ctx: &ContextoEmision,
    pin: &PinSoftware,
) -> Result<XmlGenerado, ErrorUbl> {
    generar(
        Doc {
            clase: Clase::NotaCredito(nota),
            enc: nota.encabezado(),
            doc: nota.documento(),
            ctx,
            pin,
            moneda: "",
            talonario: None,
        },
        &Secreto::Pin,
    )
}

/// Genera el XML UBL 2.1 de una nota débito (CUDE con el PIN, §11.4.5).
/// Sus totales van en `cac:RequestedMonetaryTotal`.
///
/// # Errors
/// [`ErrorUbl`]; en particular [`ErrorUbl::NoRepresentable`] si trae
/// retenciones (el esquema `DebitNote` no tiene `WithholdingTaxTotal`) y
/// [`ErrorUbl::PeriodoFaltante`] si es 32 sin [`ContextoEmision::periodo`].
pub fn generar_nota_debito(
    nota: &NotaDebito,
    ctx: &ContextoEmision,
    pin: &PinSoftware,
) -> Result<XmlGenerado, ErrorUbl> {
    generar(
        Doc {
            clase: Clase::NotaDebito(nota),
            enc: nota.encabezado(),
            doc: nota.documento(),
            ctx,
            pin,
            moneda: "",
            talonario: None,
        },
        &Secreto::Pin,
    )
}

fn sin_espacios(v: &str, campo: &'static str) -> R {
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ErrorUbl::CampoInvalido { campo });
    }
    Ok(())
}

/// Reglas que el dominio no conoce porque dependen del contexto o del esquema.
fn validar(d: &Doc<'_>) -> R {
    if d.enc.moneda != Moneda::COP {
        return Err(ErrorUbl::MonedaNoSoportada {
            moneda: d.enc.moneda.as_code(),
        });
    }
    if d.enc.emisor.identificacion.tipo() != TipoDocumentoIdentidad::Nit {
        return Err(ErrorUbl::EmisorSinNit);
    }
    if d.ctx.proveedor.tipo() != TipoDocumentoIdentidad::Nit {
        return Err(ErrorUbl::CampoInvalido {
            campo: "sts:ProviderID",
        });
    }
    sin_espacios(&d.ctx.software_id, "sts:SoftwareID")?;
    sin_espacios(&d.enc.numero, "cbc:ID")?;
    let totales = d.doc.totales();
    match d.clase {
        Clase::Factura(_) => {
            let n = d
                .ctx
                .numeracion
                .as_ref()
                .ok_or(ErrorUbl::NumeracionFaltante)?;
            if n.resolucion.is_empty() || !n.resolucion.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ErrorUbl::CampoInvalido {
                    campo: "sts:InvoiceAuthorization",
                });
            }
            let prefijo = n.prefijo.as_deref().unwrap_or("");
            if let Some(p) = &n.prefijo {
                sin_espacios(p, "sts:Prefix")?;
            }
            let consecutivo = d
                .enc
                .numero
                .strip_prefix(prefijo)
                .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|c| c.parse::<u64>().ok())
                .ok_or(ErrorUbl::FueraDeRango)?;
            if n.desde > n.hasta || consecutivo < n.desde || consecutivo > n.hasta {
                return Err(ErrorUbl::FueraDeRango);
            }
            let fecha = d.enc.emision.fecha();
            if fecha < n.vigencia_desde || fecha > n.vigencia_hasta {
                return Err(ErrorUbl::FueraDeVigencia);
            }
        }
        Clase::NotaCredito(n) => {
            if !totales.retenciones().is_empty() {
                return Err(ErrorUbl::NoRepresentable {
                    tipo: "CreditNote",
                    grupo: "WithholdingTaxTotal",
                });
            }
            if !d.doc.cuerpo().anticipos.is_empty() {
                return Err(ErrorUbl::NoRepresentable {
                    tipo: "CreditNote",
                    grupo: "PrepaidPayment",
                });
            }
            if n.referencia().is_none() && d.ctx.periodo.is_none() {
                return Err(ErrorUbl::PeriodoFaltante {
                    customization: n.operacion().as_code(),
                });
            }
        }
        Clase::NotaDebito(n) => {
            if !totales.retenciones().is_empty() {
                return Err(ErrorUbl::NoRepresentable {
                    tipo: "DebitNote",
                    grupo: "WithholdingTaxTotal",
                });
            }
            if n.referencia().is_none() && d.ctx.periodo.is_none() {
                return Err(ErrorUbl::PeriodoFaltante {
                    customization: n.operacion().as_code(),
                });
            }
        }
    }
    for nota in &d.enc.notas {
        crate::escritor::validar_texto("cbc:Note", nota)?;
    }
    Ok(())
}

fn valor_tributo(doc: &Documento, t: Tributo) -> Decimal {
    doc.totales()
        .impuestos()
        .iter()
        .find(|x| x.tributo() == t)
        .map_or(Decimal::ZERO, fe_domain::TotalTributo::valor)
}

fn generar(mut d: Doc<'_>, secreto: &Secreto<'_>) -> Result<XmlGenerado, ErrorUbl> {
    validar(&d)?;
    d.moneda = d.enc.moneda.as_code();
    let totales = d.doc.totales();
    let datos = DatosCufe {
        numero: &d.enc.numero,
        emision: d.enc.emision,
        valor_bruto: totales.valor_bruto(),
        iva: valor_tributo(d.doc, Tributo::Iva),
        inc: valor_tributo(d.doc, Tributo::Inc),
        ica: valor_tributo(d.doc, Tributo::Ica),
        total: totales.total_a_pagar(),
        nit_emisor: d.enc.emisor.identificacion.numero(),
        num_adquirente: d.enc.adquirente.identificacion.numero(),
        ambiente: d.ctx.ambiente,
    };
    let (codigo, esquema) = match secreto {
        Secreto::Clave(c) => (cufe(&datos, c)?, ESQUEMA_CUFE),
        Secreto::Pin => (cude(&datos, d.pin)?, ESQUEMA_CUDE),
    };
    let ssc = software_security_code(&d.ctx.software_id, d.pin, &d.enc.numero)?;

    let lineas = d.doc.cuerpo().lineas.len();
    let mut e = Escritor::nuevo(6_144usize.saturating_add(lineas.saturating_mul(1_800)));
    e.declaracion()?;
    let raiz = d.raiz();
    e.abrir(
        raiz,
        &[
            ("xmlns", d.espacio_nombres()),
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
    extensiones(&mut e, &d, &codigo, &ssc)?;
    encabezado(&mut e, &d, &codigo, esquema)?;
    partes(&mut e, &d)?;
    match d.clase {
        Clase::Factura(_) => {
            medios_pago(&mut e, &d)?;
            anticipos(&mut e, &d)?;
            descuentos_globales(&mut e, &d)?;
            impuestos(&mut e, &d)?;
            retenciones(&mut e, &d)?;
        }
        Clase::NotaCredito(_) => {
            medios_pago(&mut e, &d)?;
            descuentos_globales(&mut e, &d)?;
            impuestos(&mut e, &d)?;
        }
        Clase::NotaDebito(_) => {
            anticipos(&mut e, &d)?;
            descuentos_globales(&mut e, &d)?;
            medios_pago(&mut e, &d)?;
            impuestos(&mut e, &d)?;
        }
    }
    total_monetario(&mut e, &d)?;
    for (i, (l, t)) in d
        .doc
        .cuerpo()
        .lineas
        .iter()
        .zip(totales.lineas())
        .enumerate()
    {
        linea(&mut e, &d, i.saturating_add(1), l, t)?;
    }
    e.cerrar(raiz)?;
    Ok(XmlGenerado {
        xml: e.en_bytes(),
        cufe: codigo,
        emision: d.enc.emision.fecha(),
    })
}

/// `ext:UBLExtensions`: `sts:DianExtensions` y la ranura de la firma.
fn extensiones(e: &mut Escritor, d: &Doc<'_>, codigo: &Cufe, ssc: &str) -> R {
    let agencia = [
        ("schemeAgencyID", AGENCIA_ID),
        ("schemeAgencyName", AGENCIA),
    ];
    e.abrir("ext:UBLExtensions", &[])?;
    e.abrir("ext:UBLExtension", &[])?;
    e.abrir("ext:ExtensionContent", &[])?;
    e.abrir("sts:DianExtensions", &[])?;
    // Solo la factura lleva InvoiceControl (las tablas de notas, pág. 111-115,
    // no lo incluyen).
    if let (Clase::Factura(_), Some(n)) = (&d.clase, &d.ctx.numeracion) {
        e.abrir("sts:InvoiceControl", &[])?;
        e.hoja("sts:InvoiceAuthorization", &n.resolucion)?;
        e.abrir("sts:AuthorizationPeriod", &[])?;
        e.hoja("cbc:StartDate", &texto_fecha(n.vigencia_desde))?;
        e.hoja("cbc:EndDate", &texto_fecha(n.vigencia_hasta))?;
        e.cerrar("sts:AuthorizationPeriod")?;
        e.abrir("sts:AuthorizedInvoices", &[])?;
        if let Some(p) = &n.prefijo {
            e.hoja("sts:Prefix", p)?;
        }
        e.hoja("sts:From", &n.desde.to_string())?;
        e.hoja("sts:To", &n.hasta.to_string())?;
        e.cerrar("sts:AuthorizedInvoices")?;
        e.cerrar("sts:InvoiceControl")?;
    }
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
    let dv = d
        .ctx
        .proveedor
        .dv()
        .map(|v| v.to_string())
        .unwrap_or_default();
    e.hoja_con(
        "sts:ProviderID",
        &[
            agencia[0],
            agencia[1],
            ("schemeID", &dv),
            ("schemeName", "31"),
        ],
        d.ctx.proveedor.numero(),
    )?;
    e.hoja_con("sts:SoftwareID", &agencia, &d.ctx.software_id)?;
    e.cerrar("sts:SoftwareProvider")?;
    e.hoja_con("sts:SoftwareSecurityCode", &agencia, ssc)?;
    e.abrir("sts:AuthorizationProvider", &[])?;
    e.hoja_con(
        "sts:AuthorizationProviderID",
        &[
            agencia[0],
            agencia[1],
            ("schemeID", DV_DIAN),
            ("schemeName", "31"),
        ],
        NIT_DIAN,
    )?;
    e.cerrar("sts:AuthorizationProvider")?;
    // FAB36 / CAB36 (pág. 27 y 115) y §11.7.1 (pág. 677): solo la URL con el
    // CUFE/CUDE del propio documento. Los campos NumFac, FecFac, ... de §11.7
    // (pág. 673-675) son para el QR de la representación gráfica (Fase 5).
    let qr = format!("{}{}", d.ctx.ambiente.url_qr(), codigo.as_str());
    e.hoja("sts:QRCode", &qr)?;
    e.cerrar("sts:DianExtensions")?;
    e.cerrar("ext:ExtensionContent")?;
    e.cerrar("ext:UBLExtension")?;
    // Segunda extensión: ranura de la firma (Fase 3).
    e.abrir("ext:UBLExtension", &[])?;
    e.vacio("ext:ExtensionContent")?;
    e.cerrar("ext:UBLExtension")?;
    e.cerrar("ext:UBLExtensions")
}

fn periodo(e: &mut Escritor, p: &Periodo) -> R {
    e.abrir("cac:InvoicePeriod", &[])?;
    e.hoja("cbc:StartDate", &texto_fecha(p.inicio))?;
    e.hoja("cbc:EndDate", &texto_fecha(p.fin))?;
    e.cerrar("cac:InvoicePeriod")
}

fn encabezado(e: &mut Escritor, d: &Doc<'_>, codigo: &Cufe, esquema: &str) -> R {
    e.hoja("cbc:UBLVersionID", "UBL 2.1")?;
    e.hoja("cbc:CustomizationID", d.customization())?;
    e.hoja("cbc:ProfileID", d.perfil())?;
    e.hoja("cbc:ProfileExecutionID", d.ctx.ambiente.as_code())?;
    e.hoja("cbc:ID", &d.enc.numero)?;
    e.hoja_con(
        "cbc:UUID",
        &[
            ("schemeID", d.ctx.ambiente.as_code()),
            ("schemeName", esquema),
        ],
        codigo.as_str(),
    )?;
    e.hoja("cbc:IssueDate", &texto_fecha(d.enc.emision.fecha()))?;
    e.hoja("cbc:IssueTime", &texto_hora(d.enc.emision))?;
    match d.clase {
        Clase::Factura(f) => {
            if let Some(v) = f.vencimiento() {
                e.hoja("cbc:DueDate", &texto_fecha(v))?;
            }
            e.hoja("cbc:InvoiceTypeCode", f.tipo().as_code())?;
        }
        // §13.1.3: 91 = nota crédito. El esquema DebitNote no tiene tipo.
        Clase::NotaCredito(_) => e.hoja("cbc:CreditNoteTypeCode", "91")?,
        Clase::NotaDebito(_) => {}
    }
    for nota in &d.enc.notas {
        e.hoja("cbc:Note", nota)?;
    }
    e.hoja("cbc:DocumentCurrencyCode", d.moneda)?;
    e.hoja(
        "cbc:LineCountNumeric",
        &d.doc.cuerpo().lineas.len().to_string(),
    )?;
    if let Some(p) = &d.ctx.periodo {
        periodo(e, p)?;
    }
    let concepto = match d.clase {
        Clase::Factura(_) => None,
        Clase::NotaCredito(n) => Some((n.concepto().as_code(), n.concepto().nombre())),
        Clase::NotaDebito(n) => Some((n.concepto().as_code(), n.concepto().nombre())),
    };
    if let Some((codigo, nombre)) = concepto {
        e.abrir("cac:DiscrepancyResponse", &[])?;
        if let Some(r) = d.referencia() {
            e.hoja("cbc:ReferenceID", &r.numero)?;
        }
        e.hoja("cbc:ResponseCode", codigo)?;
        e.hoja("cbc:Description", nombre)?;
        e.cerrar("cac:DiscrepancyResponse")?;
    }
    if let Some(r) = d.referencia() {
        e.abrir("cac:BillingReference", &[])?;
        e.abrir("cac:InvoiceDocumentReference", &[])?;
        e.hoja("cbc:ID", &r.numero)?;
        // CBG05 / DBG05 (págs. 119 y 469) y §11.4.1 nota 2 (pág. 663): una
        // factura de contingencia tipo 03 se identifica con CUDE.
        let esquema_ref = if r.tipo == TipoFactura::Talonario {
            ESQUEMA_CUDE
        } else {
            ESQUEMA_CUFE
        };
        e.hoja_con("cbc:UUID", &[("schemeName", esquema_ref)], r.cufe.as_str())?;
        e.hoja("cbc:IssueDate", &texto_fecha(r.fecha))?;
        e.cerrar("cac:InvoiceDocumentReference")?;
        e.cerrar("cac:BillingReference")?;
    }
    if let Clase::Factura(f) = d.clase
        && f.tipo() == TipoFactura::Talonario
    {
        // FAI01-FAI06 (pág. 33-34 y 388-389): obligatorio en el tipo 03.
        // La factura de talonario la genera este mismo sistema con el
        // consecutivo de contingencia (Res. 000227, art. 1.5.1.5.7.1 num.
        // 1.1.1), así que su número, fecha y CUDE son los de esta
        // transcripción. Va después de `BillingReference` y antes de
        // `AccountingSupplierParty` (orden del esquema Invoice).
        e.abrir("cac:AdditionalDocumentReference", &[])?;
        // Una transcripción corregida referencia la factura original.
        let (numero, cude, fecha) = d.talonario.map_or(
            (
                d.enc.numero.as_str(),
                codigo.as_str(),
                d.enc.emision.fecha(),
            ),
            |t| (t.numero.as_str(), t.cude.as_str(), t.fecha),
        );
        e.hoja("cbc:ID", numero)?;
        e.hoja_con("cbc:UUID", &[("schemeName", ESQUEMA_CUDE)], cude)?;
        e.hoja("cbc:IssueDate", &texto_fecha(fecha))?;
        e.hoja("cbc:DocumentTypeCode", TIPO_DOCUMENTO_TALONARIO)?;
        e.cerrar("cac:AdditionalDocumentReference")?;
    }
    Ok(())
}

/// `cac:AdditionalDocumentReference/cbc:DocumentTypeCode` de la factura de
/// talonario referenciada por el tipo 03 (FAI06: codificación propia).
pub const TIPO_DOCUMENTO_TALONARIO: &str = "Talonario";

fn direccion(e: &mut Escritor, etiqueta: &'static str, dir: &Direccion) -> R {
    e.abrir(etiqueta, &[])?;
    if let Some(m) = dir.municipio {
        e.hoja("cbc:ID", m.as_code())?;
        e.hoja("cbc:CityName", m.nombre())?;
    }
    if let Some(cp) = &dir.codigo_postal {
        e.hoja("cbc:PostalZone", cp)?;
    }
    if let Some(dep) = dir.departamento {
        e.hoja("cbc:CountrySubentity", dep.nombre())?;
        e.hoja("cbc:CountrySubentityCode", dep.as_code())?;
    }
    e.abrir("cac:AddressLine", &[])?;
    e.hoja("cbc:Line", &dir.linea)?;
    e.cerrar("cac:AddressLine")?;
    e.abrir("cac:Country", &[])?;
    e.hoja("cbc:IdentificationCode", dir.pais.as_code())?;
    e.hoja_con("cbc:Name", &[("languageID", "es")], dir.pais.nombre())?;
    e.cerrar("cac:Country")?;
    e.cerrar(etiqueta)
}

/// `cbc:CompanyID` / `cbc:ID` con los atributos de la DIAN: `schemeID` = DV
/// (solo NIT) y `schemeName` = tipo de documento (§13.2.1).
fn identificacion(e: &mut Escritor, etiqueta: &'static str, t: &Tercero, agencia: bool) -> R {
    let id = &t.identificacion;
    let dv = id.dv().map(|v| v.to_string());
    let mut attrs: Vec<(&str, &str)> = Vec::with_capacity(4);
    if agencia {
        attrs.push(("schemeAgencyID", AGENCIA_ID));
        attrs.push(("schemeAgencyName", AGENCIA));
    }
    if let Some(dv) = &dv {
        attrs.push(("schemeID", dv));
    }
    attrs.push(("schemeName", id.tipo().as_code()));
    e.hoja_con(etiqueta, &attrs, id.numero())
}

fn parte(e: &mut Escritor, d: &Doc<'_>, etiqueta: &'static str, t: &Tercero, emisor: bool) -> R {
    e.abrir(etiqueta, &[])?;
    e.hoja("cbc:AdditionalAccountID", t.tipo_organizacion.as_code())?;
    e.abrir("cac:Party", &[])?;
    if !emisor {
        // FAK61: obligatorio para consumidor final; se informa siempre.
        e.abrir("cac:PartyIdentification", &[])?;
        identificacion(e, "cbc:ID", t, false)?;
        e.cerrar("cac:PartyIdentification")?;
    }
    e.abrir("cac:PartyName", &[])?;
    e.hoja("cbc:Name", &t.razon_social)?;
    e.cerrar("cac:PartyName")?;
    if let Some(dir) = &t.direccion {
        e.abrir("cac:PhysicalLocation", &[])?;
        direccion(e, "cac:Address", dir)?;
        e.cerrar("cac:PhysicalLocation")?;
    }
    e.abrir("cac:PartyTaxScheme", &[])?;
    e.hoja("cbc:RegistrationName", &t.razon_social)?;
    identificacion(e, "cbc:CompanyID", t, true)?;
    // FAJ26 / FAK26: varias responsabilidades separadas por ';'.
    let niveles = t
        .responsabilidades
        .iter()
        .map(|r| r.as_code())
        .collect::<Vec<_>>()
        .join(";");
    e.hoja("cbc:TaxLevelCode", &niveles)?;
    if let Some(dir) = &t.direccion {
        direccion(e, "cac:RegistrationAddress", dir)?;
    }
    e.abrir("cac:TaxScheme", &[])?;
    e.hoja("cbc:ID", t.regimen.as_code())?;
    e.hoja("cbc:Name", t.regimen.nombre())?;
    e.cerrar("cac:TaxScheme")?;
    e.cerrar("cac:PartyTaxScheme")?;
    e.abrir("cac:PartyLegalEntity", &[])?;
    e.hoja("cbc:RegistrationName", &t.razon_social)?;
    identificacion(e, "cbc:CompanyID", t, true)?;
    // FAJ50: prefijo de la numeración en CorporateRegistrationScheme/ID.
    if emisor
        && let (Clase::Factura(_), Some(p)) = (
            &d.clase,
            d.ctx.numeracion.as_ref().and_then(|n| n.prefijo.as_ref()),
        )
    {
        e.abrir("cac:CorporateRegistrationScheme", &[])?;
        e.hoja("cbc:ID", p)?;
        e.cerrar("cac:CorporateRegistrationScheme")?;
    }
    e.cerrar("cac:PartyLegalEntity")?;
    if let Some(correo) = &t.correo {
        e.abrir("cac:Contact", &[])?;
        e.hoja("cbc:ElectronicMail", correo)?;
        e.cerrar("cac:Contact")?;
    }
    e.cerrar("cac:Party")?;
    e.cerrar(etiqueta)
}

fn partes(e: &mut Escritor, d: &Doc<'_>) -> R {
    parte(e, d, "cac:AccountingSupplierParty", &d.enc.emisor, true)?;
    parte(
        e,
        d,
        "cac:AccountingCustomerParty",
        &d.enc.adquirente,
        false,
    )
}

fn medios_pago(e: &mut Escritor, d: &Doc<'_>) -> R {
    for m in &d.enc.medios_pago {
        e.abrir("cac:PaymentMeans", &[])?;
        e.hoja("cbc:ID", m.forma.as_code())?;
        e.hoja("cbc:PaymentMeansCode", m.medio.as_code())?;
        if let Some(v) = m.vencimiento {
            e.hoja("cbc:PaymentDueDate", &texto_fecha(v))?;
        }
        e.cerrar("cac:PaymentMeans")?;
    }
    Ok(())
}

/// `cac:PrepaidPayment` (informativo, §11.9.2). Sin fecha de recibido se
/// informa la de emisión (FBD05 es 1..1).
fn anticipos(e: &mut Escritor, d: &Doc<'_>) -> R {
    for (i, a) in d.doc.cuerpo().anticipos.iter().enumerate() {
        e.abrir("cac:PrepaidPayment", &[])?;
        e.hoja("cbc:ID", &i.saturating_add(1).to_string())?;
        e.monto("cbc:PaidAmount", a.valor, d.moneda)?;
        let fecha = a.fecha.unwrap_or_else(|| d.enc.emision.fecha());
        e.hoja("cbc:ReceivedDate", &texto_fecha(fecha))?;
        e.cerrar("cac:PrepaidPayment")?;
    }
    Ok(())
}

/// `MultiplierFactorNumeric` (FAQ06, FBE05, CBE05: `p (0-2)`, págs. 73, 94
/// y 176): el porcentaje informado (fe-domain ya lo limita a 2 decimales) o,
/// si el valor es fijo, `valor × 100 / base` redondeado a 2 decimales y
/// acotado a 0-100.
///
/// En el caso fijo el factor es **solo informativo**: `Amount` es el valor
/// fijo del emisor y en general `round(base × factor / 100) ≠ Amount` (p. ej.
/// 20 000 sobre 4 800 000,50 da 0,42 %, que reproduciría 20 160,00). No
/// afecta ningún total.
fn factor(dc: &DescuentoCargo, valor: Decimal, base: Decimal) -> String {
    match &dc.valor {
        ValorDescuentoCargo::Porcentaje { porcentaje, .. } => decimal_min2(*porcentaje),
        ValorDescuentoCargo::Fijo { .. } => {
            let f = valor
                .checked_mul(Decimal::ONE_HUNDRED)
                .and_then(|v| v.checked_div(base))
                .map_or(Decimal::ZERO, redondear);
            decimal_min2(f.clamp(Decimal::ZERO, Decimal::ONE_HUNDRED))
        }
    }
}

fn descuento_cargo(
    e: &mut Escritor,
    d: &Doc<'_>,
    i: usize,
    dc: &DescuentoCargo,
    valor: Decimal,
    base: Decimal,
    global: bool,
) -> R {
    e.abrir("cac:AllowanceCharge", &[])?;
    e.hoja("cbc:ID", &i.to_string())?;
    e.hoja(
        "cbc:ChargeIndicator",
        if dc.es_cargo() { "true" } else { "false" },
    )?;
    if global && let Some(c) = dc.codigo {
        e.hoja("cbc:AllowanceChargeReasonCode", c.as_code())?;
    }
    // FAQ05 (global): motivo obligatorio; FBE04 (línea): opcional.
    let motivo = match (&dc.motivo, dc.codigo) {
        (Some(m), _) => Some(m.as_str()),
        (None, Some(c)) if global => Some(c.nombre()),
        (None, None) if global => Some(if dc.es_cargo() { "Cargo" } else { "Descuento" }),
        _ => None,
    };
    if let Some(m) = motivo {
        e.hoja("cbc:AllowanceChargeReason", m)?;
    }
    e.hoja("cbc:MultiplierFactorNumeric", &factor(dc, valor, base))?;
    e.monto("cbc:Amount", valor, d.moneda)?;
    e.monto("cbc:BaseAmount", base, d.moneda)?;
    e.cerrar("cac:AllowanceCharge")
}

fn descuentos_globales(e: &mut Escritor, d: &Doc<'_>) -> R {
    let totales = d.doc.totales();
    for (i, ((dc, v), b)) in d
        .doc
        .cuerpo()
        .descuentos_cargos
        .iter()
        .zip(totales.descuentos_cargos())
        .zip(totales.bases_descuentos_cargos())
        .enumerate()
    {
        descuento_cargo(e, d, i.saturating_add(1), dc, *v, *b, true)?;
    }
    Ok(())
}

/// Unidad de las líneas que traen el tributo (para `BaseUnitMeasure` de los
/// nominales de cabecera).
fn unidad_de(d: &Doc<'_>, t: Tributo) -> &'static str {
    d.doc
        .cuerpo()
        .lineas
        .iter()
        .find(|l| l.impuestos.iter().any(|i| i.tributo == t))
        .map_or("94", |l| l.unidad.as_code())
}

fn subtotal(e: &mut Escritor, d: &Doc<'_>, s: &Subtotal, unidad: &str) -> R {
    e.abrir("cac:TaxSubtotal", &[])?;
    match s.tarifa() {
        Tarifa::Porcentaje(p) => {
            e.monto("cbc:TaxableAmount", s.base(), d.moneda)?;
            e.monto("cbc:TaxAmount", s.valor(), d.moneda)?;
            e.abrir("cac:TaxCategory", &[])?;
            e.hoja("cbc:Percent", &decimal_min2(p))?;
        }
        Tarifa::Nominal { valor_unitario } => {
            e.monto("cbc:TaxAmount", s.valor(), d.moneda)?;
            e.hoja_con(
                "cbc:BaseUnitMeasure",
                &[("unitCode", unidad)],
                &decimal_min2(s.base()),
            )?;
            e.hoja_con(
                "cbc:PerUnitAmount",
                &[("currencyID", d.moneda)],
                &decimal_min2(valor_unitario),
            )?;
            e.abrir("cac:TaxCategory", &[])?;
        }
    }
    e.abrir("cac:TaxScheme", &[])?;
    e.hoja("cbc:ID", s.tributo().as_code())?;
    e.hoja("cbc:Name", s.tributo().nombre())?;
    e.cerrar("cac:TaxScheme")?;
    e.cerrar("cac:TaxCategory")?;
    e.cerrar("cac:TaxSubtotal")
}

fn total_tributo(
    e: &mut Escritor,
    d: &Doc<'_>,
    etiqueta: &'static str,
    t: &fe_domain::TotalTributo,
) -> R {
    e.abrir(etiqueta, &[])?;
    e.monto("cbc:TaxAmount", t.valor(), d.moneda)?;
    let unidad = unidad_de(d, t.tributo());
    for s in t.subtotales() {
        subtotal(e, d, s, unidad)?;
    }
    e.cerrar(etiqueta)
}

fn impuestos(e: &mut Escritor, d: &Doc<'_>) -> R {
    for t in d.doc.totales().impuestos() {
        total_tributo(e, d, "cac:TaxTotal", t)?;
    }
    Ok(())
}

fn retenciones(e: &mut Escritor, d: &Doc<'_>) -> R {
    for t in d.doc.totales().retenciones() {
        total_tributo(e, d, "cac:WithholdingTaxTotal", t)?;
    }
    Ok(())
}

fn total_monetario(e: &mut Escritor, d: &Doc<'_>) -> R {
    let etiqueta = match d.clase {
        Clase::NotaDebito(_) => "cac:RequestedMonetaryTotal",
        _ => "cac:LegalMonetaryTotal",
    };
    let t = d.doc.totales();
    e.abrir(etiqueta, &[])?;
    e.monto("cbc:LineExtensionAmount", t.valor_bruto(), d.moneda)?;
    e.monto("cbc:TaxExclusiveAmount", t.base_imponible(), d.moneda)?;
    e.monto("cbc:TaxInclusiveAmount", t.total_con_impuestos(), d.moneda)?;
    e.monto("cbc:AllowanceTotalAmount", t.total_descuentos(), d.moneda)?;
    e.monto("cbc:ChargeTotalAmount", t.total_cargos(), d.moneda)?;
    e.monto("cbc:PrepaidAmount", t.total_anticipos(), d.moneda)?;
    if !t.redondeo().is_zero() {
        e.monto("cbc:PayableRoundingAmount", t.redondeo(), d.moneda)?;
    }
    e.monto("cbc:PayableAmount", t.total_a_pagar(), d.moneda)?;
    e.cerrar(etiqueta)
}

fn linea(e: &mut Escritor, d: &Doc<'_>, n: usize, l: &Linea, t: &fe_domain::TotalesLinea) -> R {
    let (etiqueta, cantidad) = d.etiqueta_linea();
    let unidad = l.unidad.as_code();
    let cant = decimal_min2(l.cantidad);
    e.abrir(etiqueta, &[])?;
    e.hoja("cbc:ID", &n.to_string())?;
    e.hoja_con(cantidad, &[("unitCode", unidad)], &cant)?;
    e.monto("cbc:LineExtensionAmount", t.valor(), d.moneda)?;
    if !matches!(d.clase, Clase::NotaDebito(_)) {
        e.hoja(
            "cbc:FreeOfChargeIndicator",
            if l.muestra_gratis.is_some() {
                "true"
            } else {
                "false"
            },
        )?;
    }
    if let Some(m) = &l.muestra_gratis {
        e.abrir("cac:PricingReference", &[])?;
        e.abrir("cac:AlternativeConditionPrice", &[])?;
        e.monto("cbc:PriceAmount", m.valor, d.moneda)?;
        e.hoja("cbc:PriceTypeCode", m.tipo.as_code())?;
        e.cerrar("cac:AlternativeConditionPrice")?;
        e.cerrar("cac:PricingReference")?;
    }
    let descuentos = |e: &mut Escritor| -> R {
        for (i, ((dc, v), b)) in l
            .descuentos_cargos
            .iter()
            .zip(t.descuentos_cargos())
            .zip(t.bases_descuentos_cargos())
            .enumerate()
        {
            descuento_cargo(e, d, i.saturating_add(1), dc, *v, *b, false)?;
        }
        Ok(())
    };
    // En la línea, el orden de AllowanceCharge y TaxTotal difiere entre los
    // esquemas: InvoiceLine los trae en ese orden; CreditNoteLine y
    // DebitNoteLine, al revés.
    if matches!(d.clase, Clase::Factura(_)) {
        descuentos(e)?;
    }
    // Un TaxTotal por impuesto, en el orden canónico de fe-domain (FAU04
    // toma la base del primero).
    for s in t.impuestos() {
        e.abrir("cac:TaxTotal", &[])?;
        e.monto("cbc:TaxAmount", s.valor(), d.moneda)?;
        subtotal(e, d, s, unidad)?;
        e.cerrar("cac:TaxTotal")?;
    }
    if !matches!(d.clase, Clase::Factura(_)) {
        descuentos(e)?;
    }
    e.abrir("cac:Item", &[])?;
    e.hoja("cbc:Description", &l.descripcion)?;
    e.cerrar("cac:Item")?;
    e.abrir("cac:Price", &[])?;
    e.hoja_con(
        "cbc:PriceAmount",
        &[("currencyID", d.moneda)],
        &decimal_min2(l.precio_unitario),
    )?;
    // BaseQuantity = cantidad (decisión FAV06 documentada en fe-domain).
    e.hoja_con("cbc:BaseQuantity", &[("unitCode", unidad)], &cant)?;
    e.cerrar("cac:Price")?;
    e.cerrar(etiqueta)
}
