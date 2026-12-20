//! Cuerpos de las solicitudes y lectura de las respuestas SOAP 1.2.
//!
//! La lectura usa el lector de `fe-ubl` (sin DTD ni entidades externas,
//! con límites). Los nombres se comparan sin prefijo y sin distinguir
//! mayúsculas, porque los ejemplos del anexo mezclan `zipKey`/`ZipKey`,
//! `xmlDocumentKey`/`XmlDocumentKey` y `errorMessageList`/`ErrorMessageList`
//! (pág. 328, 332, 337, 345).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use fe_ubl::leer::{Limites, Nodo, leer_con};
use secrecy::SecretString;

use crate::anexo::Metodo;
use crate::error::ErrorDian;
use crate::respuesta::{
    CodigoEstado, ErrorArchivoLote, EstadoZip, MensajeRegla, RangoNumeracion, RespuestaDian,
    RespuestaLote, RespuestaNumeracion, RespuestaXml,
};

/// Tamaño máximo de una respuesta (un `GetStatusZip` de 50 documentos con
/// sus `ApplicationResponse` en Base64 ocupa unos pocos MB).
pub(crate) const MAX_RESPUESTA: usize = 32 * 1024 * 1024;

fn escapar(t: &str, o: &mut Vec<u8>) {
    for b in t.bytes() {
        match b {
            b'&' => o.extend_from_slice(b"&amp;"),
            b'<' => o.extend_from_slice(b"&lt;"),
            b'>' => o.extend_from_slice(b"&gt;"),
            _ => o.push(b),
        }
    }
}

/// Contenido de `soap:Body` para `metodo`:
/// `<wcf:Método><wcf:param>valor</wcf:param>...</wcf:Método>` (prefijo
/// `wcf` declarado en el sobre de [`fe_crypto::wss`]).
#[must_use]
pub fn cuerpo_solicitud(metodo: Metodo, parametros: &[(&str, &str)]) -> Vec<u8> {
    let largo: usize = parametros
        .iter()
        .map(|(k, v)| k.len() * 2 + v.len() + 16)
        .sum();
    let mut o = Vec::with_capacity(largo + 64);
    o.extend_from_slice(b"<wcf:");
    o.extend_from_slice(metodo.nombre().as_bytes());
    o.push(b'>');
    for (k, v) in parametros {
        o.extend_from_slice(b"<wcf:");
        o.extend_from_slice(k.as_bytes());
        o.push(b'>');
        escapar(v, &mut o);
        o.extend_from_slice(b"</wcf:");
        o.extend_from_slice(k.as_bytes());
        o.push(b'>');
    }
    o.extend_from_slice(b"</wcf:");
    o.extend_from_slice(metodo.nombre().as_bytes());
    o.push(b'>');
    o
}

/// Respuesta interpretada según el método.
#[derive(Debug)]
pub enum Respuesta {
    /// `SendBillSync`, `GetStatus`, `SendEventUpdateStatus`.
    Dian(RespuestaDian),
    /// `SendBillAsync`, `SendTestSetAsync`.
    Lote(RespuestaLote),
    /// `GetStatusZip`.
    Zip(EstadoZip),
    /// `GetNumberingRange`.
    Numeracion(RespuestaNumeracion),
    /// `GetXmlByDocumentKey`.
    Xml(RespuestaXml),
}

fn igual(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn hijo<'a>(n: &'a Nodo, nombre: &str) -> Option<&'a Nodo> {
    n.hijos.iter().find(|h| igual(&h.nombre, nombre))
}

fn hijo_mut<'a>(n: &'a mut Nodo, nombre: &str) -> Option<&'a mut Nodo> {
    n.hijos.iter_mut().find(|h| igual(&h.nombre, nombre))
}

fn es_nil(n: &Nodo) -> bool {
    n.atributo("nil").is_some_and(|v| igual(v, "true"))
}

fn texto(n: &Nodo, nombre: &str) -> String {
    hijo(n, nombre)
        .filter(|h| !es_nil(h))
        .map(|h| h.texto.clone())
        .unwrap_or_default()
}

fn opcional(n: &Nodo, nombre: &str) -> Option<String> {
    Some(texto(n, nombre)).filter(|t| !t.is_empty())
}

fn primero(n: &Nodo, nombres: &[&str]) -> String {
    nombres
        .iter()
        .map(|k| texto(n, k))
        .find(|t| !t.is_empty())
        .unwrap_or_default()
}

/// Decodifica Base64 que puede venir partido en líneas.
pub(crate) fn decodificar_b64(t: &str) -> Result<Vec<u8>, ErrorDian> {
    let limpio: String = t.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    B64.decode(limpio.as_bytes())
        .map_err(|_| ErrorDian::Respuesta("Base64 inválido"))
}

fn b64_opcional(n: &Nodo, nombre: &str) -> Result<Option<Vec<u8>>, ErrorDian> {
    match opcional(n, nombre) {
        Some(t) => decodificar_b64(&t).map(Some),
        None => Ok(None),
    }
}

/// `DianResponse` (o el `Result` de `SendBillSync`/`GetStatus`).
fn dian(n: &Nodo) -> Result<RespuestaDian, ErrorDian> {
    let errores = hijo(n, "ErrorMessage")
        .filter(|e| !es_nil(e))
        .map(|e| {
            e.hijos
                .iter()
                .filter(|s| !s.texto.is_empty())
                .map(|s| MensajeRegla::analizar(&s.texto))
                .collect()
        })
        .unwrap_or_default();
    let codigo_texto = texto(n, "StatusCode");
    let clave_documento = opcional(n, "XmlDocumentKey");
    let mut codigo = CodigoEstado::desde_texto(&codigo_texto);
    if codigo == CodigoEstado::EnProceso && codigo_texto.is_empty() && clave_documento.is_some() {
        codigo = CodigoEstado::Otro(String::new());
    }
    Ok(RespuestaDian {
        es_valido: igual(texto(n, "IsValid").trim(), "true"),
        codigo,
        codigo_texto,
        descripcion: texto(n, "StatusDescription"),
        mensaje: texto(n, "StatusMessage"),
        errores,
        application_response: b64_opcional(n, "XmlBase64Bytes")?,
        clave_documento,
        nombre_archivo: opcional(n, "XmlFileName"),
    })
}

fn lote(n: &Nodo) -> RespuestaLote {
    let errores = hijo(n, "ErrorMessageList")
        .filter(|e| !es_nil(e))
        .map(|e| {
            e.hijos
                .iter()
                .map(|x| ErrorArchivoLote {
                    archivo: texto(x, "XmlFileName"),
                    mensaje: texto(x, "ProcessedMessage"),
                })
                .filter(|x| !x.archivo.is_empty() || !x.mensaje.is_empty())
                .collect()
        })
        .unwrap_or_default();
    RespuestaLote {
        zip_key: opcional(n, "ZipKey"),
        errores,
    }
}

fn zip(n: &Nodo) -> Result<EstadoZip, ErrorDian> {
    let respuestas = n
        .hijos
        .iter()
        .filter(|h| igual(&h.nombre, "DianResponse"))
        .map(dian)
        .collect::<Result<Vec<_>, _>>()?;
    if respuestas.is_empty()
        || respuestas
            .iter()
            .any(|r| r.codigo == CodigoEstado::EnProceso)
    {
        return Ok(EstadoZip::Procesando);
    }
    Ok(EstadoZip::Terminado(respuestas))
}

fn numero(t: &str) -> Result<u64, ErrorDian> {
    t.trim()
        .parse()
        .map_err(|_| ErrorDian::Respuesta("número de rango inválido"))
}

fn numeracion(n: &mut Nodo) -> Result<RespuestaNumeracion, ErrorDian> {
    let codigo_operacion = texto(n, "OperationCode");
    let descripcion = texto(n, "OperationDescription");
    let mut rangos = Vec::new();
    if let Some(lista) = hijo_mut(n, "ResponseList") {
        for r in &mut lista.hijos {
            // La clave técnica se mueve (sin copiarla) a un SecretString.
            let clave = hijo_mut(r, "TechnicalKey")
                .map(|k| std::mem::take(&mut k.texto))
                .filter(|k| !k.is_empty())
                .map(SecretString::from);
            rangos.push(RangoNumeracion {
                resolucion: texto(r, "ResolutionNumber"),
                fecha_resolucion: primero(r, &["ResolutionDate", "ResolutionDateTime"]),
                prefijo: primero(r, &["Prefix", "Prefijo"]),
                desde: numero(&texto(r, "FromNumber"))?,
                hasta: numero(&texto(r, "ToNumber"))?,
                vigencia_desde: primero(r, &["ValidDateFrom", "ValidDateTimeFrom"]),
                vigencia_hasta: primero(r, &["ValidDateTo", "ValidDateTimeTo"]),
                clave_tecnica_rango: clave,
            });
        }
    }
    Ok(RespuestaNumeracion {
        codigo_operacion,
        descripcion,
        rangos,
    })
}

fn recortar(t: &str, max: usize) -> String {
    t.chars().take(max).collect()
}

fn fault(f: &Nodo) -> ErrorDian {
    let code = hijo(f, "Code");
    let valor = code.map(|c| texto(c, "Value")).unwrap_or_default();
    let sub = code
        .and_then(|c| hijo(c, "Subcode"))
        .map(|s| texto(s, "Value"))
        .unwrap_or_default();
    let codigo = if sub.is_empty() {
        valor
    } else {
        format!("{valor}/{sub}")
    };
    let razon = hijo(f, "Reason")
        .map(|r| texto(r, "Text"))
        .unwrap_or_default();
    ErrorDian::SoapFault {
        codigo: recortar(&codigo, 120),
        razon: recortar(&razon, 300),
    }
}

/// Lee el sobre de respuesta de `metodo`.
///
/// # Errors
/// [`ErrorDian::SoapFault`] si el cuerpo es un `soap:Fault`;
/// [`ErrorDian::Respuesta`] si el sobre no tiene la forma esperada.
pub fn analizar_respuesta(metodo: Metodo, xml: &[u8]) -> Result<Respuesta, ErrorDian> {
    let texto_xml =
        std::str::from_utf8(xml).map_err(|_| ErrorDian::Respuesta("la respuesta no es UTF-8"))?;
    let limites = Limites {
        max_bytes: MAX_RESPUESTA,
        ..Limites::default()
    };
    let mut raiz =
        leer_con(texto_xml, &limites).map_err(|_| ErrorDian::Respuesta("XML ilegible"))?;
    if !igual(&raiz.nombre, "Envelope") {
        return Err(ErrorDian::Respuesta("falta soap:Envelope"));
    }
    if let Some(accion) = hijo(&raiz, "Header").and_then(|h| hijo(h, "Action"))
        && !igual(accion.texto.trim(), &metodo.accion_respuesta())
        && !igual(
            accion.texto.trim(),
            "http://www.w3.org/2005/08/addressing/soap/fault",
        )
    {
        return Err(ErrorDian::Respuesta("wsa:Action inesperado"));
    }
    let body = hijo_mut(&mut raiz, "Body").ok_or(ErrorDian::Respuesta("falta soap:Body"))?;
    if let Some(f) = hijo(body, "Fault") {
        return Err(fault(f));
    }
    let nombre_resp = format!("{}Response", metodo.nombre());
    let nombre_res = format!("{}Result", metodo.nombre());
    let resultado = hijo_mut(body, &nombre_resp)
        .and_then(|r| hijo_mut(r, &nombre_res))
        .ok_or(ErrorDian::Respuesta("falta el resultado del método"))?;
    Ok(match metodo {
        Metodo::SendBillSync | Metodo::GetStatus | Metodo::SendEventUpdateStatus => {
            Respuesta::Dian(dian(resultado)?)
        }
        Metodo::SendBillAsync | Metodo::SendTestSetAsync => Respuesta::Lote(lote(resultado)),
        Metodo::GetStatusZip => Respuesta::Zip(zip(resultado)?),
        Metodo::GetNumberingRange => Respuesta::Numeracion(numeracion(resultado)?),
        Metodo::GetXmlByDocumentKey => Respuesta::Xml(RespuestaXml {
            codigo: texto(resultado, "Code"),
            mensaje: texto(resultado, "Message"),
            xml: b64_opcional(resultado, "XmlBytesBase64")?,
        }),
    })
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn cuerpo_con_escape() {
        let c = cuerpo_solicitud(Metodo::GetStatus, &[("trackId", "a<b&c")]);
        assert_eq!(
            c,
            b"<wcf:GetStatus><wcf:trackId>a&lt;b&amp;c</wcf:trackId></wcf:GetStatus>".to_vec()
        );
    }

    #[test]
    fn fault_soap12() {
        let x = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>a:InvalidSecurity</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="es-CO">An error occurred when verifying security for the message.</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#;
        match analizar_respuesta(Metodo::GetStatus, x) {
            Err(ErrorDian::SoapFault { codigo, razon }) => {
                assert_eq!(codigo, "s:Sender/a:InvalidSecurity");
                assert!(razon.starts_with("An error occurred"));
            }
            otro => panic!("{otro:?}"),
        }
    }

    #[test]
    fn respuesta_inesperada() {
        assert!(matches!(
            analizar_respuesta(Metodo::GetStatus, b"<a/>"),
            Err(ErrorDian::Respuesta(_))
        ));
        assert!(matches!(
            analizar_respuesta(
                Metodo::GetStatus,
                b"<!DOCTYPE a [<!ENTITY x 'y'>]><s:Envelope/>"
            ),
            Err(ErrorDian::Respuesta(_))
        ));
    }
}
