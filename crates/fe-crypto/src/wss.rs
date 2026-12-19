//! WS-Security para el sobre SOAP 1.2 de los servicios web de la DIAN
//! (lo usará `fe-dian` en la Fase 4).
//!
//! # Fuentes (anexo 1.9)
//!
//! - §7.5 (pág. 323-324): SOAP 1.2, *document/literal*, WS-Security 1.0 con
//!   *X.509 Certificate Token Profile 1.1*, TLS 1.2 con certificado.
//! - §7.6 (pág. 324): `soap:Envelope` con `xmlns:wcf="http://wcf.dian.colombia"`
//!   y `soap:Header` con `xmlns:wsa="http://www.w3.org/2005/08/addressing"`.
//! - §15.6 (pág. 711-712, ilustración 5, configuración de SoapUI): *Key
//!   Identifier Type* = *Binary Security Token*; firma
//!   `xmldsig-more#rsa-sha256`; canonicalización
//!   `http://www.w3.org/2001/10/xml-exc-c14n#`; digest `xmlenc#sha256`; un
//!   solo certificado; **parte firmada: `To`** del espacio
//!   `http://www.w3.org/2005/08/addressing`.
//! - §15.7 (pág. 713, ilustración 6): `Timestamp` con *Time To Live* de
//!   60 000 ms y precisión de milisegundos (las respuestas de ejemplo de la
//!   DIAN, pág. 327, traen 5 minutos). Por defecto: 60 s ([`VIGENCIA_TIMESTAMP`]).
//!
//! # Estructura generada (como la de WSS4J/SoapUI)
//!
//! ```text
//! soap:Envelope (soap, wcf)
//!   soap:Header (wsa)
//!     wsse:Security soap:mustUnderstand="true" (wsse, wsu)
//!       wsu:Timestamp wsu:Id=TS-…   Created / Expires (UTC, ms)
//!       wsse:BinarySecurityToken wsu:Id=X509-…  (X509v3, Base64Binary)
//!       ds:Signature Id=SIG-…
//!         SignedInfo: exc-c14n (InclusiveNamespaces "soap wcf wsa"), rsa-sha256,
//!                     Reference URI=#id-… (exc-c14n "soap wcf", sha256)
//!         SignatureValue
//!         KeyInfo/wsse:SecurityTokenReference/wsse:Reference URI=#X509-…
//!     wsa:Action
//!     wsa:To wsu:Id=id-…
//!   soap:Body
//! ```
//!
//! # Pendiente para la Fase 4
//!
//! El anexo no detalla si el `Timestamp` también debe firmarse (SoapUI solo
//! firma `To`, como se configuró arriba) ni publica el WSDL; ambos se
//! confirmarán contra el WSDL de habilitación
//! (`https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc?wsdl`) y una
//! prueba real en el set de pruebas.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

use crate::c14n::{Documento, Modo, NS_WSU, escapar_atributo, escapar_texto};
use crate::firmador::{AlgoritmoFirma, Signer};
use crate::x509::{AnclaConfianza, Certificado};
use crate::xades::{DIGEST_SHA256, ErrorFirma, NS_DS};

/// SOAP 1.2.
pub const NS_SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
/// Servicio de la DIAN.
pub const NS_WCF: &str = "http://wcf.dian.colombia";
/// WS-Addressing.
pub const NS_WSA: &str = "http://www.w3.org/2005/08/addressing";
/// WS-Security secext 1.0.
pub const NS_WSSE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
/// C14N exclusiva.
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// `ValueType` del token X.509 v3.
pub const X509V3: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3";
/// `EncodingType` Base64.
pub const BASE64_BINARY: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";
/// Vigencia por defecto del `Timestamp` (anexo §15.7: 60 000 ms).
pub const VIGENCIA_TIMESTAMP: Duration = Duration::from_secs(60);
/// Prefijos inclusivos de `SignedInfo`.
const PREFIJOS_SI: [&str; 3] = ["soap", "wcf", "wsa"];
/// Prefijos inclusivos de la referencia a `wsa:To`.
const PREFIJOS_TO: [&str; 2] = ["soap", "wcf"];

/// Opciones del sobre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcionesSobre {
    /// `wsa:Action`, p. ej.
    /// `http://wcf.dian.colombia/IWcfDianCustomerServices/SendBillSync`.
    pub accion: String,
    /// `wsa:To`: URL del servicio.
    pub para: String,
    /// `wsu:Created`.
    pub instante: OffsetDateTime,
    /// `Expires - Created`.
    pub vigencia: Duration,
    /// Sufijo de los `wsu:Id`; `None` = aleatorio.
    pub id: Option<String>,
}

fn utc_ms(t: OffsetDateTime) -> String {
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

fn aleatorio() -> Result<String, ErrorFirma> {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| crate::firmador::ErrorFirmador::Operacion)?;
    Ok(b.iter().map(|x| format!("{x:02X}")).collect())
}

struct Partes<'a> {
    cuerpo: &'a [u8],
    op: &'a OpcionesSobre,
    sufijo: &'a str,
    certificado: &'a Certificado,
    algoritmo: AlgoritmoFirma,
}

fn attr(o: &mut Vec<u8>, k: &str, v: &str) {
    o.push(b' ');
    o.extend_from_slice(k.as_bytes());
    o.extend_from_slice(b"=\"");
    escapar_atributo(v, o);
    o.push(b'"');
}

fn texto(o: &mut Vec<u8>, t: &str) {
    escapar_texto(t, o);
}

impl Partes<'_> {
    /// Sobre completo con el digest y el valor de firma dados.
    fn armar(&self, digest: &str, valor: &str) -> Result<Vec<u8>, ErrorFirma> {
        let s = self.sufijo;
        let expira = self
            .op
            .instante
            .checked_add(
                time::Duration::try_from(self.op.vigencia)
                    .map_err(|_| ErrorFirma::Estructura("vigencia"))?,
            )
            .ok_or(ErrorFirma::Estructura("vigencia"))?;
        let mut o = Vec::with_capacity(self.cuerpo.len() + 4096);
        o.extend_from_slice(b"<soap:Envelope");
        attr(&mut o, "xmlns:soap", NS_SOAP);
        attr(&mut o, "xmlns:wcf", NS_WCF);
        o.extend_from_slice(b"><soap:Header");
        attr(&mut o, "xmlns:wsa", NS_WSA);
        o.extend_from_slice(b"><wsse:Security");
        attr(&mut o, "xmlns:wsse", NS_WSSE);
        attr(&mut o, "xmlns:wsu", NS_WSU);
        attr(&mut o, "soap:mustUnderstand", "true");
        o.extend_from_slice(b"><wsu:Timestamp");
        attr(&mut o, "wsu:Id", &format!("TS-{s}"));
        o.extend_from_slice(b"><wsu:Created>");
        texto(&mut o, &utc_ms(self.op.instante));
        o.extend_from_slice(b"</wsu:Created><wsu:Expires>");
        texto(&mut o, &utc_ms(expira));
        o.extend_from_slice(b"</wsu:Expires></wsu:Timestamp><wsse:BinarySecurityToken");
        attr(&mut o, "EncodingType", BASE64_BINARY);
        attr(&mut o, "ValueType", X509V3);
        attr(&mut o, "wsu:Id", &format!("X509-{s}"));
        o.push(b'>');
        texto(&mut o, &self.certificado.base64());
        o.extend_from_slice(b"</wsse:BinarySecurityToken><ds:Signature");
        attr(&mut o, "xmlns:ds", NS_DS);
        attr(&mut o, "Id", &format!("SIG-{s}"));
        o.extend_from_slice(b"><ds:SignedInfo><ds:CanonicalizationMethod");
        attr(&mut o, "Algorithm", EXC_C14N);
        o.extend_from_slice(b"><ec:InclusiveNamespaces");
        attr(&mut o, "xmlns:ec", EXC_C14N);
        attr(&mut o, "PrefixList", &PREFIJOS_SI.join(" "));
        o.extend_from_slice(
            b"></ec:InclusiveNamespaces></ds:CanonicalizationMethod><ds:SignatureMethod",
        );
        attr(&mut o, "Algorithm", self.algoritmo.uri());
        o.extend_from_slice(b"></ds:SignatureMethod><ds:Reference");
        attr(&mut o, "URI", &format!("#id-{s}"));
        o.extend_from_slice(b"><ds:Transforms><ds:Transform");
        attr(&mut o, "Algorithm", EXC_C14N);
        o.extend_from_slice(b"><ec:InclusiveNamespaces");
        attr(&mut o, "xmlns:ec", EXC_C14N);
        attr(&mut o, "PrefixList", &PREFIJOS_TO.join(" "));
        o.extend_from_slice(
            b"></ec:InclusiveNamespaces></ds:Transform></ds:Transforms><ds:DigestMethod",
        );
        attr(&mut o, "Algorithm", DIGEST_SHA256);
        o.extend_from_slice(b"></ds:DigestMethod><ds:DigestValue>");
        texto(&mut o, digest);
        o.extend_from_slice(b"</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>");
        texto(&mut o, valor);
        o.extend_from_slice(b"</ds:SignatureValue><ds:KeyInfo");
        attr(&mut o, "Id", &format!("KI-{s}"));
        o.extend_from_slice(b"><wsse:SecurityTokenReference");
        attr(&mut o, "wsu:Id", &format!("STR-{s}"));
        o.extend_from_slice(b"><wsse:Reference");
        attr(&mut o, "URI", &format!("#X509-{s}"));
        attr(&mut o, "ValueType", X509V3);
        o.extend_from_slice(
            b"></wsse:Reference></wsse:SecurityTokenReference></ds:KeyInfo></ds:Signature></wsse:Security><wsa:Action>",
        );
        texto(&mut o, &self.op.accion);
        o.extend_from_slice(b"</wsa:Action><wsa:To");
        attr(&mut o, "xmlns:wsu", NS_WSU);
        attr(&mut o, "wsu:Id", &format!("id-{s}"));
        o.push(b'>');
        texto(&mut o, &self.op.para);
        o.extend_from_slice(b"</wsa:To></soap:Header><soap:Body>");
        o.extend_from_slice(self.cuerpo);
        o.extend_from_slice(b"</soap:Body></soap:Envelope>");
        Ok(o)
    }
}

fn prefijos(v: &[&str]) -> Modo {
    Modo::Exclusiva(v.iter().map(|s| (*s).to_owned()).collect())
}

/// Arma y firma el sobre SOAP 1.2 con WS-Security. `cuerpo` es el contenido
/// de `soap:Body` (por ejemplo `<wcf:SendBillSync>…</wcf:SendBillSync>`),
/// que puede usar los prefijos `wcf` y `soap`.
///
/// # Errors
/// [`ErrorFirma`]; en particular [`ErrorFirma::Xml`] si el cuerpo no es XML
/// bien formado.
pub fn firmar_sobre(
    cuerpo: &[u8],
    firmador: &dyn Signer,
    op: &OpcionesSobre,
) -> Result<Vec<u8>, ErrorFirma> {
    let sufijo = match &op.id {
        Some(s) => s.clone(),
        None => aleatorio()?,
    };
    let partes = Partes {
        cuerpo,
        op,
        sufijo: &sufijo,
        certificado: firmador.cadena().firmante(),
        algoritmo: firmador.algoritmo(),
    };
    // 1. Digest de wsa:To (no depende de la firma).
    let borrador = partes.armar("", "")?;
    let doc = Documento::leer(&borrador)?;
    let to = doc
        .por_id(&format!("id-{sufijo}"))
        .ok_or(ErrorFirma::Estructura("wsa:To"))?;
    let digest = B64.encode(Sha256::digest(doc.canonizar_subarbol(
        to,
        &prefijos(&PREFIJOS_TO),
        None,
    )));
    // 2. SignedInfo canónico (no incluye SignatureValue) y firma.
    let con_digest = partes.armar(&digest, "")?;
    let doc = Documento::leer(&con_digest)?;
    let si = doc
        .buscar_todos(NS_DS, "SignedInfo")
        .first()
        .copied()
        .ok_or(ErrorFirma::Estructura("SignedInfo"))?;
    let canon = doc.canonizar_subarbol(si, &prefijos(&PREFIJOS_SI), None);
    let firma = firmador.firmar(&canon)?;
    // Igual que en XAdES: la firma debe corresponder al certificado del token.
    if !firmador
        .cadena()
        .firmante()
        .verificar_rsa(firmador.algoritmo(), &canon, &firma)?
    {
        return Err(ErrorFirma::ValorFirma);
    }
    partes.armar(&digest, &B64.encode(firma))
}

/// Resultado de [`verificar_sobre`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SobreVerificado {
    /// Certificado del `BinarySecurityToken`.
    pub certificado: Certificado,
    /// `wsa:To`.
    pub para: String,
}

fn lista_prefijos(doc: &Documento, metodo: usize) -> Vec<String> {
    doc.hijo(metodo, EXC_C14N, "InclusiveNamespaces")
        .and_then(|i| doc.elemento(i))
        .and_then(|e| e.atributo("PrefixList"))
        .map(|l| l.split_ascii_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Verifica un sobre firmado con [`firmar_sobre`] (o equivalente): un solo
/// `ds:Signature` en `wsse:Security`, C14N exclusiva, RSA-SHA256/384/512,
/// referencias por `wsu:Id` que deben incluir `wsa:To`, digest y firma con
/// el certificado del `BinarySecurityToken`, y `Timestamp` vigente en
/// `instante`. Si hay `ancla`, valida además la cadena del certificado.
///
/// # Errors
/// [`ErrorFirma`].
#[allow(clippy::too_many_lines)]
pub fn verificar_sobre(
    xml: &[u8],
    instante: OffsetDateTime,
    ancla: Option<&AnclaConfianza>,
) -> Result<SobreVerificado, ErrorFirma> {
    let doc = Documento::leer(xml)?;
    let raiz = doc.raiz();
    if !doc
        .elemento(raiz)
        .is_some_and(|e| e.es(NS_SOAP, "Envelope"))
    {
        return Err(ErrorFirma::Estructura("soap:Envelope"));
    }
    let header = doc
        .hijo(raiz, NS_SOAP, "Header")
        .ok_or(ErrorFirma::Estructura("soap:Header"))?;
    let seguridad = doc
        .hijo(header, NS_WSSE, "Security")
        .ok_or(ErrorFirma::Estructura("wsse:Security"))?;
    let firmas = doc.buscar_todos(NS_DS, "Signature");
    let [sig] = firmas.as_slice() else {
        return Err(ErrorFirma::Estructura(
            "se espera exactamente un ds:Signature",
        ));
    };
    if doc.elemento(*sig).and_then(|e| e.padre) != Some(seguridad) {
        return Err(ErrorFirma::Estructura(
            "ds:Signature fuera de wsse:Security",
        ));
    }
    // Timestamp.
    let ts = doc
        .hijo(seguridad, NS_WSU, "Timestamp")
        .ok_or(ErrorFirma::Estructura("wsu:Timestamp"))?;
    let leer_t = |local: &'static str| -> Result<OffsetDateTime, ErrorFirma> {
        let i = doc
            .hijo(ts, NS_WSU, local)
            .ok_or(ErrorFirma::Estructura("Created/Expires"))?;
        OffsetDateTime::parse(
            doc.texto(i).trim(),
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| ErrorFirma::Estructura("Created/Expires"))
    };
    let (creado, expira) = (leer_t("Created")?, leer_t("Expires")?);
    if instante < creado || instante > expira {
        return Err(ErrorFirma::Estructura("Timestamp fuera de vigencia"));
    }
    // SignedInfo.
    let si = doc
        .hijo(*sig, NS_DS, "SignedInfo")
        .ok_or(ErrorFirma::Estructura("SignedInfo"))?;
    let cm = doc
        .hijo(si, NS_DS, "CanonicalizationMethod")
        .ok_or(ErrorFirma::Estructura("CanonicalizationMethod"))?;
    if doc.elemento(cm).and_then(|e| e.atributo("Algorithm")) != Some(EXC_C14N) {
        return Err(ErrorFirma::Algoritmo("CanonicalizationMethod"));
    }
    let modo_si = Modo::Exclusiva(lista_prefijos(&doc, cm));
    let alg = doc
        .hijo(si, NS_DS, "SignatureMethod")
        .and_then(|i| doc.elemento(i))
        .and_then(|e| e.atributo("Algorithm"))
        .and_then(AlgoritmoFirma::desde_uri)
        .ok_or(ErrorFirma::Algoritmo("SignatureMethod"))?;
    let mut firmado_to = None;
    let mut alguna = false;
    for r in doc.hijos(si).collect::<Vec<_>>() {
        if !doc.elemento(r).is_some_and(|e| e.es(NS_DS, "Reference")) {
            continue;
        }
        alguna = true;
        let e = doc.elemento(r).ok_or(ErrorFirma::Estructura("Reference"))?;
        let id = e
            .atributo("URI")
            .and_then(|u| u.strip_prefix('#'))
            .ok_or(ErrorFirma::Referencia("URI"))?;
        let destino = doc
            .por_id(id)
            .ok_or(ErrorFirma::Referencia("Id inexistente"))?;
        let ts_ = doc
            .hijo(r, NS_DS, "Transforms")
            .ok_or(ErrorFirma::Referencia("Transforms"))?;
        let t: Vec<usize> = doc.hijos(ts_).collect();
        let [t] = t.as_slice() else {
            return Err(ErrorFirma::Referencia("se espera una transformación"));
        };
        if doc.elemento(*t).and_then(|x| x.atributo("Algorithm")) != Some(EXC_C14N) {
            return Err(ErrorFirma::Referencia("transformación no admitida"));
        }
        let modo = Modo::Exclusiva(lista_prefijos(&doc, *t));
        let dm = doc
            .hijo(r, NS_DS, "DigestMethod")
            .and_then(|i| doc.elemento(i))
            .and_then(|x| x.atributo("Algorithm"))
            .ok_or(ErrorFirma::Estructura("DigestMethod"))?;
        if dm != DIGEST_SHA256 {
            return Err(ErrorFirma::Algoritmo("DigestMethod"));
        }
        let dv = doc
            .hijo(r, NS_DS, "DigestValue")
            .ok_or(ErrorFirma::Estructura("DigestValue"))?;
        let esperado = B64
            .decode(doc.texto(dv).trim())
            .map_err(|_| ErrorFirma::Base64)?;
        let real = Sha256::digest(doc.canonizar_subarbol(destino, &modo, None));
        if real.as_slice() != esperado.as_slice() {
            return Err(ErrorFirma::Digest("wsa:To"));
        }
        if doc
            .elemento(destino)
            .is_some_and(|x| x.es(NS_WSA, "To") && x.padre == Some(header))
        {
            firmado_to = Some(destino);
        }
    }
    if !alguna {
        return Err(ErrorFirma::Estructura("Reference"));
    }
    let to = firmado_to.ok_or(ErrorFirma::Referencia("wsa:To no está firmado"))?;
    // Certificado del BinarySecurityToken referenciado.
    let ki = doc
        .hijo(*sig, NS_DS, "KeyInfo")
        .ok_or(ErrorFirma::Estructura("KeyInfo"))?;
    let str_ = doc
        .hijo(ki, NS_WSSE, "SecurityTokenReference")
        .ok_or(ErrorFirma::Estructura("SecurityTokenReference"))?;
    let rf = doc
        .hijo(str_, NS_WSSE, "Reference")
        .and_then(|i| doc.elemento(i))
        .and_then(|e| e.atributo("URI"))
        .and_then(|u| u.strip_prefix('#'))
        .ok_or(ErrorFirma::Referencia("SecurityTokenReference"))?;
    let bst = doc
        .por_id(rf)
        .filter(|&i| {
            doc.elemento(i)
                .is_some_and(|e| e.es(NS_WSSE, "BinarySecurityToken") && e.padre == Some(seguridad))
        })
        .ok_or(ErrorFirma::Referencia("BinarySecurityToken"))?;
    let der = B64
        .decode(doc.texto(bst).trim())
        .map_err(|_| ErrorFirma::Base64)?;
    let certificado = Certificado::desde_der(&der)?;
    let sv = doc
        .hijo(*sig, NS_DS, "SignatureValue")
        .ok_or(ErrorFirma::Estructura("SignatureValue"))?;
    let valor = B64
        .decode(doc.texto(sv).trim())
        .map_err(|_| ErrorFirma::Base64)?;
    let canon = doc.canonizar_subarbol(si, &modo_si, None);
    if !certificado.verificar_rsa(alg, &canon, &valor)? {
        return Err(ErrorFirma::ValorFirma);
    }
    if let Some(a) = ancla {
        a.validar(&certificado, &[], instante)?;
    }
    Ok(SobreVerificado {
        certificado,
        para: doc.texto(to),
    })
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn hora_utc_con_milisegundos() {
        assert_eq!(
            utc_ms(datetime!(2026-12-18 10:30:15.5 -5)),
            "2026-12-18T15:30:15.500Z"
        );
    }
}
