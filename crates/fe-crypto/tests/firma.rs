//! Firma XAdES-EPES, PKCS#12 y WS-Security con la PKI de prueba en memoria
//! (`--features pruebas`). Las llaves nunca se escriben a disco.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::time::Duration;

use fe_crypto::c14n::{Documento, c14n};
use fe_crypto::firmador::FirmadorP12Local;
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::wss::{OpcionesSobre, VIGENCIA_TIMESTAMP, firmar_sobre, verificar_sobre};
use fe_crypto::xades::{ModoDigest, POLITICA_HASH_SHA256, POLITICA_URL};
use fe_crypto::{
    AlgoritmoFirma, ErrorCertificado, ErrorFirma, ErrorFirmador, OpcionesFirma,
    OpcionesVerificacion, Signer, firmar_enveloped, verificar_firma_con,
};
use secrecy::SecretString;
use time::OffsetDateTime;
use time::macros::{date, datetime};

const INSTANTE: OffsetDateTime = datetime!(2026-12-18 09:00:00.125 -5);

/// Documento UBL mínimo, indentado y con atributos desordenados (no
/// canónico): la firma debe canonizarlo para el digest. `ds` y `xades` no
/// están declarados: los declara el `ds:Signature`.
const DOC: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"
         xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <ext:UBLExtensions>
    <ext:UBLExtension><ext:ExtensionContent></ext:ExtensionContent></ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:ID schemeName="b" schemeID='a'>SETP990000001</cbc:ID>
  <cbc:IssueDate>2026-12-18</cbc:IssueDate>
  <cbc:Note>a &amp; b &#x3E; "c"</cbc:Note>
</Invoice>
"#;

fn posicion(xml: &[u8]) -> usize {
    let r = b"<ext:ExtensionContent>";
    xml.windows(r.len()).position(|w| w == r).unwrap() + r.len()
}

fn firmar(f: &dyn Signer, op: &OpcionesFirma) -> Result<Vec<u8>, ErrorFirma> {
    firmar_enveloped(
        DOC.as_bytes(),
        posicion(DOC.as_bytes()),
        Some(date!(2026 - 12 - 18)),
        f,
        op,
    )
}

fn ahora() -> OpcionesVerificacion {
    OpcionesVerificacion::en(OffsetDateTime::now_utc())
}

fn reemplazar(xml: &[u8], de: &str, a: &str) -> Vec<u8> {
    let s = std::str::from_utf8(xml).unwrap();
    assert!(s.contains(de), "no está: {de}");
    s.replacen(de, a, 1).into_bytes()
}

#[test]
fn firma_documento_no_canonico_y_verifica() {
    let pki = PkiPruebas::global();
    for alg in [
        AlgoritmoFirma::RsaSha256,
        AlgoritmoFirma::RsaSha384,
        AlgoritmoFirma::RsaSha512,
    ] {
        let f = pki.firmador_con(&pki.vigente, alg).unwrap();
        let x = firmar(&f, &OpcionesFirma::en(INSTANTE)).unwrap();
        let s = std::str::from_utf8(&x).unwrap();
        assert!(s.contains(alg.uri()));
        assert!(s.contains("xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""));
        assert!(s.contains(POLITICA_URL) && s.contains(POLITICA_HASH_SHA256));
        let v = verificar_firma_con(&x, &pki.ancla(), &ahora()).unwrap();
        assert_eq!(v.algoritmo, alg);
        assert_eq!(v.instante_firma, INSTANTE);
        // Para la verificación cruzada con xmlsec1 (scripts/verificar-firma.sh).
        if let Some(dir) = std::env::var_os("FE_FIRMA_SALIDA") {
            let d = Path::new(&dir).join("solo-firma");
            std::fs::create_dir_all(&d).unwrap();
            let nombre = alg.uri().rsplit('#').next().unwrap();
            std::fs::write(d.join(format!("no-canonico-{nombre}.xml")), &x).unwrap();
            // La PKI es propia de este proceso: solo su parte pública.
            std::fs::create_dir_all(d.join("pki")).unwrap();
            std::fs::write(d.join("pki/raiz.pem"), &pki.raiz_pem).unwrap();
            std::fs::write(d.join("pki/subordinada.pem"), &pki.subordinada_pem).unwrap();
            std::fs::write(d.join("pki/crl.pem"), &pki.crl_pem).unwrap();
        }
    }
}

#[test]
fn bytes_canonicos_exige_documento_canonico() {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    // Con ModoDigest::BytesCanonicos sobre un documento NO canónico el
    // digest sale mal y la verificación lo detecta: por eso fe-ubl solo lo
    // usa sobre su salida (que prueba ser canónica).
    let op = OpcionesFirma {
        modo: ModoDigest::BytesCanonicos,
        ..OpcionesFirma::en(INSTANTE)
    };
    let x = firmar(&f, &op).unwrap();
    assert_eq!(
        verificar_firma_con(&x, &pki.ancla(), &ahora()),
        Err(ErrorFirma::Digest("documento"))
    );
}

#[test]
fn alteraciones_detectadas() {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    let x = firmar(&f, &OpcionesFirma::en(INSTANTE)).unwrap();
    let ancla = pki.ancla();

    // Contenido del documento.
    let a = reemplazar(&x, "SETP990000001", "SETP990000002");
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Digest("documento"))
    );
    // Espacios fuera de la firma también cuentan (C14N conserva el texto).
    let a = reemplazar(&x, "</cbc:Note>\n", "</cbc:Note>\n ");
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Digest("documento"))
    );
    // Pero reordenar atributos o cambiar comillas no (son la misma forma canónica).
    let a = reemplazar(
        &x,
        r#"schemeName="b" schemeID='a'"#,
        r#"schemeID="a" schemeName="b""#,
    );
    verificar_firma_con(&a, &ancla, &ahora()).unwrap();
    // SignedProperties (rol).
    let a = reemplazar(&x, ">supplier<", ">third party<");
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Digest("SignedProperties"))
    );
    // SigningTime.
    let a = reemplazar(&x, "09:00:00.125", "09:00:01.125");
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Digest("SignedProperties"))
    );
    // SignatureValue.
    let s = std::str::from_utf8(&x).unwrap();
    let i = s.find("<ds:SignatureValue").unwrap();
    let j = i + s[i..].find('>').unwrap() + 1;
    let mut a = x.clone();
    a[j + 10] = if a[j + 10] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::ValorFirma)
    );
    // SignedInfo (algoritmo cambiado: ya no es la firma).
    let a = reemplazar(&x, "xmldsig-more#rsa-sha256", "xmldsig-more#rsa-sha512");
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::ValorFirma)
    );
}

#[test]
fn ataques_de_estructura() {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    let op = OpcionesFirma {
        id: Some("xmldsig-fijo".into()),
        ..OpcionesFirma::en(INSTANTE)
    };
    let x = firmar(&f, &op).unwrap();
    let ancla = pki.ancla();
    // Id duplicado (signature wrapping): el lector lo rechaza.
    let a = reemplazar(
        &x,
        "<cbc:IssueDate>",
        r#"<cbc:Note Id="xmldsig-fijo-signedprops">x</cbc:Note><cbc:IssueDate>"#,
    );
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Xml(fe_crypto::c14n::ErrorXml::IdRepetido))
    );
    // Dos firmas.
    let s = std::str::from_utf8(&x).unwrap();
    let i = s.find("<ds:Signature ").unwrap();
    let k = s.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let firma = &s[i..k].replace("xmldsig-fijo", "xmldsig-otro");
    let a = reemplazar(
        &x,
        "</ext:UBLExtensions>",
        &format!(
            "<ext:UBLExtension><ext:ExtensionContent>{firma}</ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions>"
        ),
    );
    assert!(matches!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Estructura(_))
    ));
    // DOCTYPE / entidades: rechazados antes de mirar la firma.
    let a = reemplazar(
        &x,
        "<Invoice ",
        "<!DOCTYPE Invoice [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><Invoice ",
    );
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Xml(fe_crypto::c14n::ErrorXml::Doctype))
    );
    // Política distinta.
    let a = reemplazar(
        &x,
        POLITICA_HASH_SHA256,
        "AAAAvtcG5aIzgYo0tIsSQeVJBDnUnfSOfBpxXrmor0Y=",
    );
    assert_eq!(
        verificar_firma_con(&a, &ancla, &ahora()),
        Err(ErrorFirma::Digest("SignedProperties"))
    );
}

#[test]
fn certificados_invalidos() {
    let pki = PkiPruebas::global();
    let ancla = pki.ancla();
    // Revocado.
    let x = firmar(
        &pki.firmador(&pki.revocado).unwrap(),
        &OpcionesFirma::en(INSTANTE),
    )
    .unwrap();
    assert!(matches!(
        verificar_firma_con(&x, &ancla, &ahora()),
        Err(ErrorFirma::Certificado(ErrorCertificado::Revocado { .. }))
    ));
    // Vencido: no se puede firmar hoy.
    assert!(matches!(
        firmar(
            &pki.firmador(&pki.vencido).unwrap(),
            &OpcionesFirma::en(INSTANTE)
        ),
        Err(ErrorFirma::Certificado(ErrorCertificado::NoVigente { .. }))
    ));
    // Sin no repudio (ZD07).
    let x = firmar(
        &pki.firmador(&pki.sin_no_repudio).unwrap(),
        &OpcionesFirma::en(INSTANTE),
    )
    .unwrap();
    assert_eq!(
        verificar_firma_con(&x, &ancla, &ahora()),
        Err(ErrorFirma::Certificado(ErrorCertificado::UsoDeLlave))
    );
    // Sin la CRL exigida.
    let mut sin_crl = pki.ancla();
    sin_crl.crls.clear();
    let x = firmar(
        &pki.firmador(&pki.vigente).unwrap(),
        &OpcionesFirma::en(INSTANTE),
    )
    .unwrap();
    assert_eq!(
        verificar_firma_con(&x, &sin_crl, &ahora()),
        Err(ErrorFirma::Certificado(ErrorCertificado::SinCrl))
    );
    // FAD09e: IssueDate distinto del día de la firma.
    assert_eq!(
        firmar(
            &pki.firmador(&pki.vigente).unwrap(),
            &OpcionesFirma::en(datetime!(2026-12-17 23:59:59 -5))
        ),
        Err(ErrorFirma::FechaEmisionDistinta)
    );
}

#[test]
fn ranura_invalida() {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    let op = OpcionesFirma::en(INSTANTE);
    for pos in [0, 10, DOC.find("<cbc:ID").unwrap(), DOC.len()] {
        assert_eq!(
            firmar_enveloped(DOC.as_bytes(), pos, None, &f, &op),
            Err(ErrorFirma::Ranura)
        );
    }
}

#[test]
fn pkcs12_ida_y_vuelta() {
    let pki = PkiPruebas::global();
    // Contraseña generada en la prueba (no es un secreto real).
    let clave = format!("prueba-{}", std::process::id());
    let p12 = pki.p12(&pki.vigente, &clave).unwrap();
    let f = FirmadorP12Local::desde_bytes(&p12, &SecretString::from(clave.clone())).unwrap();
    assert_eq!(f.cadena().certificados().len(), 3);
    assert_eq!(f.cadena().firmante(), &pki.vigente.certificado);
    let x = firmar(&f, &OpcionesFirma::en(INSTANTE)).unwrap();
    verificar_firma_con(&x, &pki.ancla(), &ahora()).unwrap();
    // Contraseña errada.
    assert!(matches!(
        FirmadorP12Local::desde_bytes(&p12, &SecretString::from("otra".to_owned())),
        Err(ErrorFirmador::Contenedor)
    ));
    // Archivo inexistente.
    assert!(matches!(
        FirmadorP12Local::abrir(Path::new("/no/existe.p12"), &SecretString::from(clave)),
        Err(ErrorFirmador::Lectura)
    ));
}

#[test]
fn firma_en_el_pool_bloqueante() {
    let pki = PkiPruebas::global();
    let f: std::sync::Arc<dyn Signer> = std::sync::Arc::new(pki.firmador(&pki.vigente).unwrap());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let x = rt
        .block_on(fe_crypto::firmar_async(
            DOC.as_bytes().to_vec(),
            posicion(DOC.as_bytes()),
            Some(date!(2026 - 12 - 18)),
            f,
            OpcionesFirma::en(INSTANTE),
        ))
        .unwrap();
    verificar_firma_con(&x, &pki.ancla(), &ahora()).unwrap();
}

// --- WS-Security ------------------------------------------------------------

fn opciones_sobre(instante: OffsetDateTime) -> OpcionesSobre {
    OpcionesSobre {
        accion: "http://wcf.dian.colombia/IWcfDianCustomerServices/GetStatus".into(),
        para: "https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc".into(),
        instante,
        vigencia: VIGENCIA_TIMESTAMP,
        id: None,
    }
}

const CUERPO: &str = "<wcf:GetStatus><wcf:trackId>0123456789abcdef</wcf:trackId></wcf:GetStatus>";

#[test]
fn sobre_ws_security() {
    let pki = PkiPruebas::global();
    let f = pki.firmador(&pki.vigente).unwrap();
    let t = OffsetDateTime::now_utc();
    let x = firmar_sobre(CUERPO.as_bytes(), &f, &opciones_sobre(t)).unwrap();
    let s = std::str::from_utf8(&x).unwrap();
    for esperado in [
        "<soap:Envelope ",
        "xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\"",
        "xmlns:wcf=\"http://wcf.dian.colombia\"",
        "soap:mustUnderstand=\"true\"",
        "<wsu:Timestamp ",
        "ValueType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3\"",
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">",
        "<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\">",
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\">",
        "<wsse:SecurityTokenReference ",
        "<wsa:Action>http://wcf.dian.colombia/IWcfDianCustomerServices/GetStatus</wsa:Action>",
        CUERPO,
    ] {
        assert!(s.contains(esperado), "falta {esperado}");
    }
    // Una sola referencia, a wsa:To.
    assert_eq!(s.matches("<ds:Reference ").count(), 1);
    let v = verificar_sobre(&x, t, Some(&pki.ancla())).unwrap();
    assert_eq!(v.certificado, pki.vigente.certificado);
    assert_eq!(v.para, opciones_sobre(t).para);
    // Bien formado y legible por el lector seguro.
    Documento::leer(&x).unwrap();

    // wsa:To cambiado (redirigir el sobre a otro servicio).
    let a = s.replacen("vpfe-hab.dian.gov.co", "vpfe.dian.gov.co", 1);
    assert_eq!(
        verificar_sobre(a.as_bytes(), t, None),
        Err(ErrorFirma::Digest("wsa:To"))
    );
    // Timestamp vencido (60 s, §15.7).
    assert_eq!(
        verificar_sobre(&x, t + Duration::from_secs(61), None),
        Err(ErrorFirma::Estructura("Timestamp fuera de vigencia"))
    );
    // Firma alterada.
    let i = s.find("<ds:SignatureValue>").unwrap() + "<ds:SignatureValue>".len();
    let mut a = x.clone();
    a[i + 5] = if a[i + 5] == b'A' { b'B' } else { b'A' };
    assert_eq!(verificar_sobre(&a, t, None), Err(ErrorFirma::ValorFirma));
    // Cadena del certificado: revocado.
    let r = firmar_sobre(
        CUERPO.as_bytes(),
        &pki.firmador(&pki.revocado).unwrap(),
        &opciones_sobre(t),
    )
    .unwrap();
    assert!(matches!(
        verificar_sobre(&r, t, Some(&pki.ancla())),
        Err(ErrorFirma::Certificado(ErrorCertificado::Revocado { .. }))
    ));
    // Cuerpo mal formado.
    assert!(matches!(
        firmar_sobre(b"<wcf:GetStatus>", &f, &opciones_sobre(t)),
        Err(ErrorFirma::Xml(_))
    ));
}

// --- Ejemplos de la DIAN ----------------------------------------------------

/// El lector seguro y la C14N procesan todos los XML de ejemplo del anexo
/// (incluidos los firmados) y la forma canónica es idempotente.
#[test]
fn ejemplos_dian_se_canonizan() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/dian/caja/Ejemplificaciones");
    let mut pila = vec![dir];
    let mut n = 0;
    let mut firmados = 0;
    while let Some(d) = pila.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                pila.push(p);
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("xml")) {
                let datos = std::fs::read(&p).unwrap();
                let c = c14n(&datos).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
                assert_eq!(c14n(&c).unwrap(), c, "{}", p.display());
                let doc = Documento::leer(&datos).unwrap();
                if !doc
                    .buscar_todos(fe_crypto::xades::NS_DS, "Signature")
                    .is_empty()
                {
                    firmados += 1;
                }
                n += 1;
            }
        }
    }
    assert!(n >= 38, "ejemplos: {n}");
    assert!(firmados >= 38, "firmados: {firmados}");
}

/// Documentos recibidos (buzón): la vigencia de la cadena se evalúa en el
/// `SigningTime` y una revocación posterior a la firma no la invalida; la
/// CRL es la vigente hoy. La verificación normal sigue exigiendo todo en
/// el instante de verificación.
#[test]
fn verificacion_de_recibidos_en_el_signing_time() {
    use fe_crypto::pruebas::INSTANTE_VENCIDO;
    let pki = PkiPruebas::global();
    let ancla = pki.ancla();
    let sin_fecha = |op: OpcionesVerificacion| OpcionesVerificacion {
        fecha_emision: false,
        ..op
    };
    let hoy = OffsetDateTime::now_utc();
    // Firmado en 2020 con un certificado que venció en 2021.
    let x = firmar_enveloped(
        DOC.as_bytes(),
        posicion(DOC.as_bytes()),
        None,
        &pki.firmador(&pki.vencido).unwrap(),
        &OpcionesFirma::en(INSTANTE_VENCIDO),
    )
    .unwrap();
    assert!(matches!(
        verificar_firma_con(&x, &ancla, &sin_fecha(OpcionesVerificacion::en(hoy))),
        Err(ErrorFirma::Certificado(ErrorCertificado::NoVigente { .. }))
    ));
    verificar_firma_con(&x, &ancla, &sin_fecha(OpcionesVerificacion::recibido(hoy))).unwrap();
    // Revocado ayer: lo firmado antes vale, lo firmado después no.
    let antes = firmar(
        &pki.firmador(&pki.revocado).unwrap(),
        &OpcionesFirma::en(INSTANTE),
    )
    .unwrap();
    verificar_firma_con(&antes, &ancla, &OpcionesVerificacion::recibido(hoy)).unwrap();
    let ahora_mismo = hoy.to_offset(time::UtcOffset::from_hms(-5, 0, 0).unwrap());
    let despues = firmar_enveloped(
        DOC.as_bytes(),
        posicion(DOC.as_bytes()),
        None,
        &pki.firmador(&pki.revocado).unwrap(),
        &OpcionesFirma::en(ahora_mismo),
    )
    .unwrap();
    assert!(matches!(
        verificar_firma_con(
            &despues,
            &ancla,
            &sin_fecha(OpcionesVerificacion::recibido(hoy))
        ),
        Err(ErrorFirma::Certificado(ErrorCertificado::Revocado { .. }))
    ));
    // Firma en el futuro: rechazada también para recibidos (DC24).
    let futuro = firmar_enveloped(
        DOC.as_bytes(),
        posicion(DOC.as_bytes()),
        None,
        &pki.firmador(&pki.vigente).unwrap(),
        &OpcionesFirma::en(ahora_mismo + time::Duration::days(2)),
    )
    .unwrap();
    assert_eq!(
        verificar_firma_con(
            &futuro,
            &ancla,
            &sin_fecha(OpcionesVerificacion::recibido(hoy))
        ),
        Err(ErrorFirma::FechaFirmaFutura)
    );
}

/// Identificación del titular en el certificado: NIT (atributo de las ECD
/// con DV y `serialNumber`) o cédula (`serialNumber`).
#[test]
fn identificaciones_del_titular() {
    use fe_crypto::pruebas::Titular;
    let pki = PkiPruebas::global();
    assert_eq!(
        pki.vigente.certificado.identificaciones(),
        vec!["900000001".to_owned(), "9000000012".to_owned()]
    );
    let p = pki.firmante_de(&Titular::Nit("900108281")).unwrap();
    assert!(
        p.certificado
            .identificaciones()
            .contains(&"900108281".to_owned())
    );
    let c = pki.firmante_de(&Titular::Cedula("1098765432")).unwrap();
    assert!(
        c.certificado
            .identificaciones()
            .contains(&"1098765432".to_owned())
    );
    assert!(
        !c.certificado
            .identificaciones()
            .contains(&"900108281".to_owned())
    );
    assert_eq!(fe_crypto::x509::dv_nit("900000001"), Some(2));
    assert_eq!(fe_crypto::x509::dv_nit("800197268"), Some(4));
    assert_eq!(fe_crypto::x509::dv_nit("900-1"), None);
}
