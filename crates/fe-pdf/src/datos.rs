//! Datos de la representación gráfica, leídos del XML **firmado**.
//!
//! El anexo exige que todo lo que muestre la representación gráfica esté en
//! el XML del documento (§5.8, pág. 20): por eso nada se toma de la base de
//! datos ni de la petición original, solo del UBL firmado (y de la respuesta
//! de la DIAN para la leyenda de validación).

use fe_ubl::leer::{Limites, Nodo, leer_con};
use rust_decimal::Decimal;

use crate::ErrorPdf;

/// Tercero (emisor o adquirente) tal como figura en el XML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parte {
    /// `PartyTaxScheme/RegistrationName`.
    pub razon_social: String,
    /// `PartyName/Name` (nombre comercial), si difiere.
    pub nombre_comercial: Option<String>,
    /// Tipo de documento (`CompanyID/@schemeName`: 31 NIT, 13 CC, ...).
    pub tipo_documento: String,
    /// `CompanyID`.
    pub identificacion: String,
    /// DV (`CompanyID/@schemeID`) si es NIT.
    pub dv: Option<String>,
    /// `TaxLevelCode` (responsabilidades fiscales).
    pub responsabilidades: String,
    /// `TaxScheme/Name` (régimen / tributo).
    pub tributo: String,
    /// Dirección (línea, ciudad, departamento).
    pub direccion: String,
    /// `Contact/ElectronicMail`.
    pub correo: Option<String>,
    /// `Contact/Telephone`.
    pub telefono: Option<String>,
}

/// Línea del documento.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Linea {
    /// `cbc:ID`.
    pub id: String,
    /// `Item/Description`.
    pub descripcion: String,
    /// Cantidad (texto del XML).
    pub cantidad: String,
    /// `unitCode`.
    pub unidad: String,
    /// `Price/PriceAmount`.
    pub precio: String,
    /// Impuestos de la línea (`IVA 19.00`, ...).
    pub impuestos: String,
    /// `LineExtensionAmount`.
    pub total: String,
    /// Muestra gratis (`FreeOfChargeIndicator`).
    pub gratis: bool,
}

/// Impuesto o retención agregados.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tributo {
    /// `TaxScheme/Name`.
    pub nombre: String,
    /// `Percent` o `PerUnitAmount`.
    pub tarifa: String,
    /// `TaxableAmount`.
    pub base: String,
    /// `TaxAmount`.
    pub valor: String,
}

/// Numeración autorizada (`sts:InvoiceControl`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolucion {
    /// `InvoiceAuthorization`.
    pub numero: String,
    /// `AuthorizationPeriod/StartDate`.
    pub desde_fecha: String,
    /// `AuthorizationPeriod/EndDate`.
    pub hasta_fecha: String,
    /// `AuthorizedInvoices/Prefix`.
    pub prefijo: String,
    /// `AuthorizedInvoices/From`.
    pub desde: String,
    /// `AuthorizedInvoices/To`.
    pub hasta: String,
}

/// Factura referenciada por una nota (`BillingReference`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Referencia {
    /// Número.
    pub numero: String,
    /// CUFE.
    pub cufe: String,
    /// Fecha.
    pub fecha: String,
    /// `DiscrepancyResponse/Description`.
    pub motivo: Option<String>,
}

/// Todo lo que se pinta.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Datos {
    /// Título (`FACTURA ELECTRÓNICA DE VENTA`, ...).
    pub titulo: String,
    /// `InvoiceTypeCode` / `CreditNoteTypeCode` (o vacío).
    pub tipo_codigo: String,
    /// `cbc:ID`.
    pub numero: String,
    /// `IssueDate`.
    pub fecha: String,
    /// `IssueTime`.
    pub hora: String,
    /// `DueDate` o `PaymentDueDate`.
    pub vencimiento: Option<String>,
    /// `DocumentCurrencyCode`.
    pub moneda: String,
    /// `ProfileExecutionID` (`1` producción, `2` pruebas).
    pub ambiente: String,
    /// CUFE / CUDE.
    pub cufe: String,
    /// `CUFE` o `CUDE` (de `UUID/@schemeName`).
    pub etiqueta_cufe: String,
    /// Contenido del QR (§11.7, pág. 673-675): `NumFac`, `FecFac`,
    /// `HorFac`, `NitFac`, `DocAdq`, `ValFac`, `ValIva`, `ValOtroIm`,
    /// `ValTolFac`, CUFE/CUDE y la URL de `sts:QRCode`, una por línea.
    pub qr: String,
    /// URL de consulta de la DIAN (`sts:QRCode`, §11.7.1, pág. 677).
    pub url_consulta: String,
    /// Emisor.
    pub emisor: Parte,
    /// Adquirente.
    pub adquirente: Parte,
    /// Numeración autorizada (facturas).
    pub resolucion: Option<Resolucion>,
    /// Factura referenciada (notas).
    pub referencia: Option<Referencia>,
    /// Forma de pago (`1` contado, `2` crédito) y medio.
    pub pago: String,
    /// Líneas.
    pub lineas: Vec<Linea>,
    /// Impuestos.
    pub impuestos: Vec<Tributo>,
    /// Retenciones.
    pub retenciones: Vec<Tributo>,
    /// Totales en orden (`(etiqueta, valor)`).
    pub totales: Vec<(&'static str, String)>,
    /// `cbc:Note`.
    pub notas: Vec<String>,
    /// `sts:SoftwareProvider/sts:ProviderID` (NIT del proveedor del software).
    pub proveedor_software: String,
    /// `sts:SoftwareProvider/sts:SoftwareID` (identificador del software
    /// que asigna la DIAN).
    pub software_id: String,
    /// Leyenda de la validación de la DIAN (fecha y hora), si ya se validó.
    pub validacion: Option<String>,
}

fn texto(n: &Nodo, ruta: &[&str]) -> String {
    n.texto_en(ruta).unwrap_or_default().to_owned()
}

fn opcional(n: &Nodo, ruta: &[&str]) -> Option<String> {
    n.texto_en(ruta)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
}

/// Monto del QR (pág. 675): punto decimal, dos decimales, sin separador
/// de miles ni símbolo. Redondeo explícito a 2 decimales.
fn monto_qr(d: Decimal) -> String {
    format!(
        "{:.2}",
        d.round_dp_with_strategy(2, rust_decimal::RoundingStrategy::MidpointAwayFromZero)
    )
}

fn decimal(t: Option<&str>) -> Decimal {
    t.and_then(|v| v.trim().parse::<Decimal>().ok())
        .unwrap_or(Decimal::ZERO)
}

/// URL de consulta (§11.7.1, pág. 677): la de `sts:QRCode` (si el XML trae
/// el bloque de versiones anteriores, su línea con `https://`); si no
/// trae ninguna, la del ambiente (`ProfileExecutionID`) con el CUFE/CUDE.
fn url_consulta(qr_xml: &str, ambiente: &str, cufe: &str) -> String {
    if let Some(u) = qr_xml
        .lines()
        .map(str::trim)
        .rfind(|l| l.starts_with("https://"))
    {
        return u.to_owned();
    }
    let base = if ambiente == "1" {
        "https://catalogo-vpfe.dian.gov.co"
    } else {
        "https://catalogo-vpfe-hab.dian.gov.co"
    };
    format!("{base}/document/searchqr?documentkey={cufe}")
}

/// Contenido del QR según §11.7 (pág. 673-675), en el orden del ejemplo
/// de la pág. 675.
fn contenido_qr(raiz: &Nodo, mt: &Nodo, etiqueta_cufe: &str, url: &str) -> String {
    let (mut iva, mut otros) = (Decimal::ZERO, Decimal::ZERO);
    for t in raiz.hijos.iter().filter(|h| h.nombre == "TaxTotal") {
        let valor = decimal(t.texto_en(&["TaxAmount"]));
        let esquema = t
            .texto_en(&["TaxSubtotal", "TaxCategory", "TaxScheme", "ID"])
            .unwrap_or_default();
        if esquema == "01" {
            iva += valor;
        } else {
            otros += valor;
        }
    }
    let nit = |parte: &str| texto(raiz, &[parte, "Party", "PartyTaxScheme", "CompanyID"]);
    [
        format!("NumFac: {}", texto(raiz, &["ID"])),
        format!("FecFac: {}", texto(raiz, &["IssueDate"])),
        format!("HorFac: {}", texto(raiz, &["IssueTime"])),
        format!("NitFac: {}", nit("AccountingSupplierParty")),
        format!("DocAdq: {}", nit("AccountingCustomerParty")),
        format!(
            "ValFac: {}",
            monto_qr(decimal(mt.texto_en(&["LineExtensionAmount"])))
        ),
        format!("ValIva: {}", monto_qr(iva)),
        format!("ValOtroIm: {}", monto_qr(otros)),
        format!(
            "ValTolFac: {}",
            monto_qr(decimal(mt.texto_en(&["PayableAmount"])))
        ),
        format!("{etiqueta_cufe}: {}", texto(raiz, &["UUID"])),
        url.to_owned(),
    ]
    .join("\n")
}

/// Monto del XML con separador de miles (`1785000.00` → `1.785.000,00`).
/// Decimal exacto, sin `f64`; si no es un número se deja tal cual.
#[must_use]
pub fn monto(t: &str) -> String {
    let Ok(d) = t.trim().parse::<Decimal>() else {
        return t.to_owned();
    };
    let d = d.round_dp_with_strategy(2, rust_decimal::RoundingStrategy::MidpointNearestEven);
    let s = format!("{:.2}", d.abs());
    let (entero, dec) = s.split_once('.').unwrap_or((s.as_str(), "00"));
    let mut grupos = String::with_capacity(entero.len() + entero.len() / 3);
    for (i, c) in entero.chars().enumerate() {
        if i > 0 && (entero.len() - i) % 3 == 0 {
            grupos.push('.');
        }
        grupos.push(c);
    }
    let signo = if d.is_sign_negative() && !d.is_zero() {
        "-"
    } else {
        ""
    };
    format!("{signo}{grupos},{dec}")
}

fn parte(raiz: &Nodo, rol: &str) -> Parte {
    let Some(p) = raiz.ruta(&[rol, "Party"]) else {
        return Parte::default();
    };
    let pts = p.ruta(&["PartyTaxScheme"]);
    let cid = pts.and_then(|x| x.ruta(&["CompanyID"]));
    let tipo = cid
        .and_then(|c| c.atributo("schemeName"))
        .unwrap_or_default()
        .to_owned();
    let direccion = p
        .ruta(&["PhysicalLocation", "Address"])
        .or_else(|| pts.and_then(|x| x.ruta(&["RegistrationAddress"])))
        .map(|a| {
            [
                texto(a, &["AddressLine", "Line"]),
                texto(a, &["CityName"]),
                texto(a, &["CountrySubentity"]),
            ]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
        })
        .unwrap_or_default();
    let razon = pts
        .map(|x| texto(x, &["RegistrationName"]))
        .unwrap_or_default();
    let comercial = opcional(p, &["PartyName", "Name"]).filter(|n| *n != razon);
    Parte {
        razon_social: razon,
        nombre_comercial: comercial,
        dv: if tipo == "31" {
            cid.and_then(|c| c.atributo("schemeID")).map(str::to_owned)
        } else {
            None
        },
        tipo_documento: tipo,
        identificacion: cid.map(|c| c.texto.clone()).unwrap_or_default(),
        responsabilidades: pts.map(|x| texto(x, &["TaxLevelCode"])).unwrap_or_default(),
        tributo: pts
            .map(|x| texto(x, &["TaxScheme", "Name"]))
            .unwrap_or_default(),
        direccion,
        correo: opcional(p, &["Contact", "ElectronicMail"]),
        telefono: opcional(p, &["Contact", "Telephone"]),
    }
}

fn tarifa(sub: &Nodo) -> String {
    let cat = sub.ruta(&["TaxCategory"]);
    if let Some(p) = cat.and_then(|c| opcional(c, &["Percent"])) {
        format!("{p} %")
    } else if let Some(u) = opcional(sub, &["PerUnitAmount"]) {
        format!("{} por unidad", monto(&u))
    } else {
        String::new()
    }
}

fn tributos(raiz: &Nodo, grupo: &str) -> Vec<Tributo> {
    raiz.todos(grupo)
        .flat_map(|t| t.todos("TaxSubtotal"))
        .map(|s| Tributo {
            nombre: texto(s, &["TaxCategory", "TaxScheme", "Name"]),
            tarifa: tarifa(s),
            base: monto(&texto(s, &["TaxableAmount"])),
            valor: monto(&texto(s, &["TaxAmount"])),
        })
        .collect()
}

fn linea(n: &Nodo) -> Linea {
    let cantidad = n
        .hijos
        .iter()
        .find(|h| {
            matches!(
                h.nombre.as_str(),
                "InvoicedQuantity" | "CreditedQuantity" | "DebitedQuantity"
            )
        })
        .cloned()
        .unwrap_or_default();
    let impuestos = n
        .todos("TaxTotal")
        .flat_map(|t| t.todos("TaxSubtotal"))
        .map(|s| {
            format!(
                "{} {}",
                texto(s, &["TaxCategory", "TaxScheme", "Name"]),
                tarifa(s)
            )
            .trim()
            .to_owned()
        })
        .collect::<Vec<_>>()
        .join(", ");
    Linea {
        id: texto(n, &["ID"]),
        descripcion: texto(n, &["Item", "Description"]),
        cantidad: cantidad.texto.clone(),
        unidad: cantidad.atributo("unitCode").unwrap_or_default().to_owned(),
        precio: monto(&texto(n, &["Price", "PriceAmount"])),
        impuestos,
        total: monto(&texto(n, &["LineExtensionAmount"])),
        gratis: n
            .descendientes()
            .any(|d| d.nombre == "FreeOfChargeIndicator" && d.texto == "true"),
    }
}

fn titulo(raiz: &Nodo) -> (String, String) {
    match raiz.nombre.as_str() {
        "Invoice" => {
            let c = texto(raiz, &["InvoiceTypeCode"]);
            let t = match c.as_str() {
                "02" => "FACTURA ELECTRÓNICA DE VENTA - EXPORTACIÓN",
                "03" => "FACTURA ELECTRÓNICA DE VENTA - CONTINGENCIA FACTURADOR",
                "04" => "FACTURA ELECTRÓNICA DE VENTA - CONTINGENCIA DIAN",
                _ => "FACTURA ELECTRÓNICA DE VENTA",
            };
            (t.to_owned(), c)
        }
        "CreditNote" => (
            "NOTA CRÉDITO ELECTRÓNICA".to_owned(),
            texto(raiz, &["CreditNoteTypeCode"]),
        ),
        _ => ("NOTA DÉBITO ELECTRÓNICA".to_owned(), String::new()),
    }
}

/// Lee los datos del XML firmado. `validacion` es la leyenda de la DIAN
/// (fecha y hora), si ya se validó.
///
/// # Errors
/// [`ErrorPdf::Xml`] si no es una factura o nota legible.
pub fn desde_xml(xml: &[u8], validacion: Option<String>) -> Result<Datos, ErrorPdf> {
    let s = std::str::from_utf8(xml).map_err(|_| ErrorPdf::Xml("UTF-8"))?;
    let raiz = leer_con(s, &Limites::default()).map_err(|_| ErrorPdf::Xml("XML ilegible"))?;
    if !matches!(raiz.nombre.as_str(), "Invoice" | "CreditNote" | "DebitNote") {
        return Err(ErrorPdf::Xml("raíz"));
    }
    let numero = opcional(&raiz, &["ID"]).ok_or(ErrorPdf::Xml("cbc:ID"))?;
    let uuid = raiz.ruta(&["UUID"]).ok_or(ErrorPdf::Xml("cbc:UUID"))?;
    let dian = raiz
        .descendientes()
        .find(|n| n.nombre == "DianExtensions")
        .ok_or(ErrorPdf::Xml("DianExtensions"))?;
    let qr_xml = opcional(dian, &["QRCode"]).ok_or(ErrorPdf::Xml("QRCode"))?;
    let url = url_consulta(&qr_xml, &texto(&raiz, &["ProfileExecutionID"]), &uuid.texto);
    let resolucion = dian.ruta(&["InvoiceControl"]).map(|c| Resolucion {
        numero: texto(c, &["InvoiceAuthorization"]),
        desde_fecha: texto(c, &["AuthorizationPeriod", "StartDate"]),
        hasta_fecha: texto(c, &["AuthorizationPeriod", "EndDate"]),
        prefijo: texto(c, &["AuthorizedInvoices", "Prefix"]),
        desde: texto(c, &["AuthorizedInvoices", "From"]),
        hasta: texto(c, &["AuthorizedInvoices", "To"]),
    });
    let referencia = raiz
        .ruta(&["BillingReference", "InvoiceDocumentReference"])
        .map(|r| Referencia {
            numero: texto(r, &["ID"]),
            cufe: texto(r, &["UUID"]),
            fecha: texto(r, &["IssueDate"]),
            motivo: opcional(&raiz, &["DiscrepancyResponse", "Description"]),
        });
    let pago = raiz
        .ruta(&["PaymentMeans"])
        .map(|p| {
            let forma = match texto(p, &["ID"]).as_str() {
                "1" => "Contado",
                "2" => "Crédito",
                _ => "",
            };
            format!("{forma} (medio {})", texto(p, &["PaymentMeansCode"]))
                .trim()
                .to_owned()
        })
        .unwrap_or_default();
    let vencimiento = opcional(&raiz, &["DueDate"])
        .or_else(|| opcional(&raiz, &["PaymentMeans", "PaymentDueDate"]));
    let mt = raiz
        .ruta(&["LegalMonetaryTotal"])
        .or_else(|| raiz.ruta(&["RequestedMonetaryTotal"]))
        .ok_or(ErrorPdf::Xml("MonetaryTotal"))?;
    let mut totales = Vec::new();
    for (etiqueta, campo, siempre) in [
        ("Subtotal (valor bruto)", "LineExtensionAmount", true),
        ("Base gravable", "TaxExclusiveAmount", true),
        ("Total con impuestos", "TaxInclusiveAmount", true),
        ("Descuentos globales", "AllowanceTotalAmount", false),
        ("Cargos globales", "ChargeTotalAmount", false),
        ("Anticipos", "PrepaidAmount", false),
        ("Redondeo", "PayableRoundingAmount", false),
        ("TOTAL A PAGAR", "PayableAmount", true),
    ] {
        if let Some(v) = opcional(mt, &[campo]) {
            let cero = v.parse::<Decimal>().is_ok_and(|d| d.is_zero());
            if siempre || !cero {
                totales.push((etiqueta, monto(&v)));
            }
        }
    }
    let (titulo, tipo_codigo) = titulo(&raiz);
    let etiqueta_cufe = uuid
        .atributo("schemeName")
        .and_then(|s| s.split('-').next())
        .unwrap_or("CUFE")
        .to_owned();
    let qr = contenido_qr(&raiz, mt, &etiqueta_cufe, &url);
    let lineas = raiz
        .hijos
        .iter()
        .filter(|h| {
            matches!(
                h.nombre.as_str(),
                "InvoiceLine" | "CreditNoteLine" | "DebitNoteLine"
            )
        })
        .map(linea)
        .collect();
    Ok(Datos {
        titulo,
        tipo_codigo,
        numero,
        fecha: texto(&raiz, &["IssueDate"]),
        hora: texto(&raiz, &["IssueTime"]),
        vencimiento,
        moneda: texto(&raiz, &["DocumentCurrencyCode"]),
        ambiente: texto(&raiz, &["ProfileExecutionID"]),
        cufe: uuid.texto.clone(),
        etiqueta_cufe,
        qr,
        url_consulta: url,
        emisor: parte(&raiz, "AccountingSupplierParty"),
        adquirente: parte(&raiz, "AccountingCustomerParty"),
        resolucion,
        referencia,
        pago,
        lineas,
        impuestos: tributos(&raiz, "TaxTotal"),
        retenciones: tributos(&raiz, "WithholdingTaxTotal"),
        totales,
        notas: raiz
            .todos("Note")
            .map(|n| n.texto.clone())
            .filter(|n| !n.is_empty())
            .collect(),
        proveedor_software: texto(dian, &["SoftwareProvider", "ProviderID"]),
        software_id: texto(dian, &["SoftwareProvider", "SoftwareID"]),
        validacion,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contenido_del_qr_segun_el_anexo() {
        let xml = r#"<Invoice xmlns:cbc="c" xmlns:cac="a" xmlns:ext="e" xmlns:sts="s">
          <ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent><sts:DianExtensions>
          <sts:QRCode>https://catalogo-vpfe.dian.gov.co/document/searchqr?documentkey=e5ba</sts:QRCode>
          </sts:DianExtensions></ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions>
          <cbc:ID>323200000129</cbc:ID><cbc:UUID schemeName="CUFE-SHA384">e5ba</cbc:UUID>
          <cbc:IssueDate>2019-01-16</cbc:IssueDate><cbc:IssueTime>10:53:10-05:00</cbc:IssueTime>
          <cac:AccountingSupplierParty><cac:Party><cac:PartyTaxScheme><cbc:CompanyID>700085371</cbc:CompanyID></cac:PartyTaxScheme></cac:Party></cac:AccountingSupplierParty>
          <cac:AccountingCustomerParty><cac:Party><cac:PartyTaxScheme><cbc:CompanyID>800199436</cbc:CompanyID></cac:PartyTaxScheme></cac:Party></cac:AccountingCustomerParty>
          <cac:TaxTotal><cbc:TaxAmount>285000.00</cbc:TaxAmount><cac:TaxSubtotal><cac:TaxCategory><cac:TaxScheme><cbc:ID>01</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:TaxSubtotal></cac:TaxTotal>
          <cac:TaxTotal><cbc:TaxAmount>0</cbc:TaxAmount><cac:TaxSubtotal><cac:TaxCategory><cac:TaxScheme><cbc:ID>04</cbc:ID></cac:TaxScheme></cac:TaxCategory></cac:TaxSubtotal></cac:TaxTotal>
          <cac:LegalMonetaryTotal><cbc:LineExtensionAmount>1500000</cbc:LineExtensionAmount><cbc:PayableAmount>1785000.00</cbc:PayableAmount></cac:LegalMonetaryTotal>
          </Invoice>"#;
        let raiz = leer_con(xml, &Limites::default()).unwrap();
        let mt = raiz.ruta(&["LegalMonetaryTotal"]).unwrap();
        // Ejemplo de la pág. 675 (con FecFac válida).
        assert_eq!(
            contenido_qr(
                &raiz,
                mt,
                "CUFE",
                &url_consulta(
                    "x\nhttps://catalogo-vpfe.dian.gov.co/document/searchqr?documentkey=e5ba",
                    "1",
                    "e5ba"
                )
            ),
            "NumFac: 323200000129\nFecFac: 2019-01-16\nHorFac: 10:53:10-05:00\nNitFac: 700085371\nDocAdq: 800199436\nValFac: 1500000.00\nValIva: 285000.00\nValOtroIm: 0.00\nValTolFac: 1785000.00\nCUFE: e5ba\nhttps://catalogo-vpfe.dian.gov.co/document/searchqr?documentkey=e5ba"
        );
        assert_eq!(
            url_consulta("NroFactura=X\nCUFE=e5ba", "2", "e5ba"),
            "https://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey=e5ba"
        );
    }

    #[test]
    fn montos_con_miles() {
        assert_eq!(monto("1785000.00"), "1.785.000,00");
        assert_eq!(monto("0.00"), "0,00");
        assert_eq!(monto("999.5"), "999,50");
        assert_eq!(monto("1000"), "1.000,00");
        assert_eq!(monto("-1234.565"), "-1.234,56");
        assert_eq!(monto("x"), "x");
    }
}
