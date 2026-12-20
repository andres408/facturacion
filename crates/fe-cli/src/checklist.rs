//! Checklist previo al envío. Si **cualquier** punto falla, `fe-cli` no
//! envía nada.
//!
//! Por documento:
//! 1. `ProfileExecutionID` = 2 y destino de habilitación (`vpfe-hab`; en
//!    `--simulado`, el simulador local).
//! 2. XSD local (xmllint contra `deploy/ci/xsd/*-DIAN.xsd`, que incluye el
//!    maindoc de la caja y `DIAN_UBL_Structures.xsd`), con la misma única
//!    excepción que `scripts/validar-xsd.sh`: la enumeración de `schemeID`
//!    de `ProviderID`/`AuthorizationProviderID`.
//! 3. CUFE/CUDE recalculado = `cbc:UUID`.
//! 4. Firma XAdES verificada con la confianza configurada.
//! 5. Totales: [`fe_domain::validar_totales`] y `PayableAmount` del XML =
//!    total calculado (2 decimales).
//! 6. Zona `-05:00` en `IssueTime` y en `xades:SigningTime`.
//! 7. Notas: la factura referenciada es del set y está aceptada.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fe_crypto::AnclaConfianza;
use fe_crypto::xades::{OpcionesVerificacion, verificar_firma_con};
use fe_dian::{Ambiente, ClaseDocumento, Destino};
use fe_domain::{DocumentoDeclarado, validar_totales};
use fe_ubl::SecretoCufe;
use serde::Serialize;
use time::OffsetDateTime;

use crate::set::{Emision, Firmado};

/// Error de xmllint que se admite (contradicción de la caja de la DIAN; ver
/// `scripts/validar-xsd.sh`).
pub const EXCEPCION_SCHEMEID: &str = "ProviderID', attribute 'schemeID': [facet 'enumeration']";

/// Resultado de un punto del checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Punto {
    /// Documento (número).
    pub documento: String,
    /// Punto.
    pub punto: &'static str,
    /// Aprobado.
    pub ok: bool,
    /// Detalle (sin datos personales).
    pub detalle: String,
}

/// Cómo validar el XSD.
#[derive(Debug, Clone)]
pub enum Xsd {
    /// xmllint con los XSD bajo esta raíz del repositorio.
    Xmllint(PathBuf),
    /// Omitido (solo `--simulado` sin `--xsd-raiz`).
    Omitido,
}

/// Contexto del checklist.
pub struct Contexto<'a> {
    /// Destino del envío.
    pub destino: &'a Destino,
    /// Si el destino es el simulador local.
    pub simulado: bool,
    /// Confianza de la firma.
    pub ancla: &'a AnclaConfianza,
    /// Secretos del CUFE.
    pub emision: &'a Emision,
    /// XSD.
    pub xsd: &'a Xsd,
    /// CUFE de las facturas aceptadas del set.
    pub facturas_aceptadas: &'a HashSet<String>,
}

fn punto(doc: &str, p: &'static str, ok: bool, detalle: impl Into<String>) -> Punto {
    Punto {
        documento: doc.to_owned(),
        punto: p,
        ok,
        detalle: detalle.into(),
    }
}

/// Verifica un documento (bloqueante: xmllint y verificación de firma).
#[must_use]
pub fn verificar(f: &Firmado, c: &Contexto<'_>) -> Vec<Punto> {
    let n = f.generado.numero.as_str();
    let xml = f.doc.xml();
    let texto = std::str::from_utf8(xml).unwrap_or_default();
    let raiz = fe_ubl::leer::leer(texto).ok();
    let mut v = Vec::with_capacity(7);

    // 1. Ambiente y destino.
    let destino_ok = c.destino.ambiente() == Ambiente::Pruebas
        && (c.destino.es_habilitacion_dian() || c.simulado);
    v.push(punto(
        n,
        "ambiente",
        f.doc.ambiente() == Ambiente::Pruebas && destino_ok,
        format!(
            "ProfileExecutionID={:?}, destino={}",
            f.doc.ambiente(),
            c.destino.url()
        ),
    ));

    // 2. XSD.
    v.push(match c.xsd {
        Xsd::Omitido => punto(n, "xsd", true, "omitido (--simulado sin --xsd-raiz)"),
        Xsd::Xmllint(r) => match validar_xsd(r, f.doc.clase(), xml) {
            Ok(()) => punto(n, "xsd", true, "xmllint OK"),
            Err(e) => punto(n, "xsd", false, e),
        },
    });

    // 3. CUFE/CUDE.
    let secreto = match f.doc.clase() {
        ClaseDocumento::Factura => SecretoCufe::ClaveTecnica(&c.emision.clave),
        _ => SecretoCufe::Pin(&c.emision.pin),
    };
    v.push(match fe_ubl::verificar_cufe(texto, secreto) {
        Ok(k) if k.as_str() == f.doc.cufe() => punto(n, "cufe", true, "recalculado = UUID"),
        Ok(_) => punto(n, "cufe", false, "recalculado distinto de UUID"),
        Err(e) => punto(n, "cufe", false, e.to_string()),
    });

    // 4. Firma.
    let ahora = OffsetDateTime::now_utc();
    v.push(
        match verificar_firma_con(xml, c.ancla, &OpcionesVerificacion::en(ahora)) {
            Ok(_) => punto(n, "firma", true, "XAdES verificada"),
            Err(e) => punto(n, "firma", false, e.to_string()),
        },
    );

    // 5. Totales.
    let calculado = f.generado.documento.totales().total_a_pagar().round_dp(2);
    let ruta_total = match f.doc.clase() {
        ClaseDocumento::NotaDebito => ["RequestedMonetaryTotal", "PayableAmount"],
        _ => ["LegalMonetaryTotal", "PayableAmount"],
    };
    let declarado = raiz
        .as_ref()
        .and_then(|r| r.texto_en(&ruta_total))
        .and_then(|t| rust_decimal::Decimal::from_str_exact(t).ok());
    let reglas = validar_totales(&DocumentoDeclarado::from(&f.generado.documento));
    v.push(match (reglas, declarado) {
        (Ok(()), Some(x)) if x == calculado => {
            punto(n, "totales", true, format!("PayableAmount={calculado}"))
        }
        (Ok(()), x) => punto(
            n,
            "totales",
            false,
            format!("PayableAmount XML={x:?} calculado={calculado}"),
        ),
        (Err(e), _) => punto(n, "totales", false, format!("{} reglas", e.len())),
    });

    // 6. Zona horaria.
    let hora = raiz.as_ref().and_then(|r| r.texto_en(&["IssueTime"]));
    let firma = raiz
        .as_ref()
        .and_then(|r| r.descendientes().find(|x| x.nombre == "SigningTime"))
        .map(|x| x.texto.as_str());
    let zona = |t: Option<&str>| t.is_some_and(|t| t.ends_with("-05:00"));
    v.push(punto(
        n,
        "zona -05:00",
        zona(hora) && zona(firma),
        format!("IssueTime={hora:?} SigningTime={firma:?}"),
    ));

    // 7. Referencia de las notas.
    if f.doc.clase() != ClaseDocumento::Factura {
        let r = raiz
            .as_ref()
            .and_then(|r| r.texto_en(&["BillingReference", "InvoiceDocumentReference", "UUID"]));
        let ok = r.is_some_and(|r| c.facturas_aceptadas.contains(r))
            && r == f.generado.referencia.as_deref();
        v.push(punto(
            n,
            "referencia",
            ok,
            if ok {
                "factura del set aceptada"
            } else {
                "la factura referenciada no es una factura aceptada del set"
            },
        ));
    }
    v
}

/// Valida con xmllint. `Ok` si es válido, o si el único error es
/// [`EXCEPCION_SCHEMEID`].
///
/// # Errors
/// Texto breve del primer error (sin contenido del documento).
pub fn validar_xsd(raiz: &Path, clase: ClaseDocumento, xml: &[u8]) -> Result<(), String> {
    let tipo = match clase {
        ClaseDocumento::Factura => "Invoice",
        ClaseDocumento::NotaCredito => "CreditNote",
        ClaseDocumento::NotaDebito => "DebitNote",
        ClaseDocumento::Evento => return Err("sin XSD para eventos".into()),
    };
    let esquema = raiz.join("deploy/ci/xsd").join(format!("{tipo}-DIAN.xsd"));
    if !esquema.is_file() {
        return Err(format!("no existe {}", esquema.display()));
    }
    let mut hijo = Command::new("xmllint")
        .args(["--noout", "--nonet", "--schema"])
        .arg(&esquema)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("xmllint: {e}"))?;
    if let Some(mut entrada) = hijo.stdin.take() {
        entrada
            .write_all(xml)
            .map_err(|e| format!("xmllint: {e}"))?;
    }
    let salida = hijo
        .wait_with_output()
        .map_err(|e| format!("xmllint: {e}"))?;
    let err = String::from_utf8_lossy(&salida.stderr);
    interpretar_xmllint(salida.status.code(), &err)
}

/// Interpreta el código y la salida de errores de xmllint.
///
/// # Errors
/// Primer error no admitido (solo el mensaje de xmllint, recortado).
pub fn interpretar_xmllint(codigo: Option<i32>, stderr: &str) -> Result<(), String> {
    let extra: Vec<&str> = stderr
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| !l.contains(EXCEPCION_SCHEMEID))
        .filter(|l| !l.ends_with(" fails to validate") && !l.ends_with(" validates"))
        .collect();
    match (codigo, extra.first()) {
        (Some(0 | 3), None) => Ok(()),
        (_, Some(l)) => Err(l.chars().take(200).collect()),
        (c, None) => Err(format!("xmllint terminó con {c:?}")),
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn excepcion_schemeid_como_validar_xsd_sh() {
        let solo = "-:12: element ProviderID: Schemas validity error : Element '{urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2}ProviderID', attribute 'schemeID': [facet 'enumeration'] The value '4' is not an element of the set {'31'}.\n- fails to validate\n";
        assert_eq!(interpretar_xmllint(Some(3), solo), Ok(()));
        assert_eq!(interpretar_xmllint(Some(0), "- validates\n"), Ok(()));
        let otro = "-:3: element Foo: Schemas validity error : Element 'Foo': This element is not expected.\n- fails to validate\n";
        assert!(interpretar_xmllint(Some(3), otro).is_err());
        assert!(interpretar_xmllint(Some(3), &format!("{solo}{otro}")).is_err());
        // Error de carga del esquema (código 5) aunque no haya líneas.
        assert!(interpretar_xmllint(Some(5), "").is_err());
        assert!(interpretar_xmllint(None, "").is_err());
    }
}
