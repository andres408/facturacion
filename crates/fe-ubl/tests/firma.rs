//! Firma XAdES-EPES de la muestra (factura, contingencia, NC, ND) con la PKI
//! de prueba en memoria, verificación propia y casos negativos.
//!
//! Con `FE_FIRMA_SALIDA=<dir>` escribe para el paso `firma` de
//! `scripts/ci-local.sh` (`scripts/verificar-firma.sh`):
//! - `<dir>/<nombre>.xml`: documentos firmados que `xmlsec1` debe aceptar;
//! - `<dir>/negativos/<caso>.xml`: documentos que `xmlsec1` debe rechazar;
//! - `<dir>/pki/{raiz,subordinada,crl}.pem`: confianza para `xmlsec1`.
//!
//! Solo se escriben certificados y CRL (públicos): las llaves de prueba no
//! salen de la memoria.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod comun;

use std::path::PathBuf;

use comun::*;
use fe_crypto::c14n::c14n;
use fe_crypto::pruebas::{INSTANTE_VENCIDO, PkiPruebas};
use fe_crypto::xades::{OpcionesFirma, OpcionesVerificacion, RolFirmante, verificar_firma_con};
use fe_crypto::{ErrorCertificado, ErrorFirma};
use time::OffsetDateTime;
use time::macros::datetime;

/// Instante de firma de la muestra: el mismo día de `cbc:IssueDate`
/// (2026-12-18, FAD09e).
const INSTANTE: OffsetDateTime = datetime!(2026-12-18 10:31:00.250 -5);

fn opciones() -> OpcionesFirma {
    OpcionesFirma::en(INSTANTE)
}

fn verificacion() -> OpcionesVerificacion {
    OpcionesVerificacion::en(OffsetDateTime::now_utc())
}

fn salida() -> Option<PathBuf> {
    std::env::var_os("FE_FIRMA_SALIDA").map(PathBuf::from)
}

fn escribir(rel: &str, datos: &[u8]) {
    if let Some(dir) = salida() {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, datos).unwrap();
    }
}

/// Cambia el primer dígito del texto de `<etiqueta ...>` por otro dígito.
fn alterar_digito(xml: &[u8], etiqueta: &str) -> Vec<u8> {
    let mut v = xml.to_vec();
    let i = v
        .windows(etiqueta.len())
        .position(|w| w == etiqueta.as_bytes())
        .unwrap();
    let j = i + v[i..].iter().position(|&b| b == b'>').unwrap() + 1;
    let k = j + v[j..].iter().position(u8::is_ascii_digit).unwrap();
    v[k] = if v[k] == b'9' { b'1' } else { v[k] + 1 };
    v
}

/// Cambia el primer carácter del `DigestValue` de la referencia de
/// `SignedProperties`.
fn alterar_digest_signedprops(xml: &[u8]) -> Vec<u8> {
    let mut v = xml.to_vec();
    let tipo = b"Type=\"http://uri.etsi.org/01903#SignedProperties\"";
    let i = v.windows(tipo.len()).position(|w| w == tipo).unwrap();
    let dv = b"<ds:DigestValue>";
    let j = i + v[i..].windows(dv.len()).position(|w| w == dv).unwrap() + dv.len();
    v[j] = if v[j] == b'A' { b'B' } else { b'A' };
    v
}

#[test]
fn muestra_firmada_y_verificada() {
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let ancla = pki.ancla();
    escribir("pki/raiz.pem", pki.raiz_pem.as_bytes());
    escribir("pki/subordinada.pem", pki.subordinada_pem.as_bytes());
    escribir("pki/crl.pem", pki.crl_pem.as_bytes());

    let mut tipos = std::collections::BTreeSet::new();
    for (nombre, m) in muestras() {
        let x = m.generar().unwrap();
        // El generador emite XML canónico: el digest sale de los bytes.
        assert_eq!(c14n(x.xml()).unwrap(), sin_declaracion(x.xml()), "{nombre}");

        let f = x.firmar(&firmador, &opciones()).unwrap();
        assert_eq!(f.cufe(), x.cufe());
        // Splice: lo de antes y lo de después de la ranura no cambia.
        let pos = x.posicion_firma().unwrap();
        assert_eq!(&f.xml()[..pos], &x.xml()[..pos], "{nombre}");
        assert!(f.xml().ends_with(&x.xml()[pos..]), "{nombre}");
        // El firmado sigue siendo canónico (la firma también se emite así).
        assert_eq!(c14n(f.xml()).unwrap(), sin_declaracion(f.xml()), "{nombre}");

        let v = verificar_firma_con(f.xml(), &ancla, &verificacion())
            .unwrap_or_else(|e| panic!("{nombre}: {e}"));
        assert_eq!(v.firmante, pki.vigente.certificado);
        assert_eq!(v.cadena.len(), 3);
        assert_eq!(v.rol, RolFirmante::Facturador);
        assert_eq!(v.instante_firma, INSTANTE);

        let s = std::str::from_utf8(f.xml()).unwrap();
        assert_eq!(s.matches("<ds:Signature ").count(), 1);
        assert_eq!(
            s.matches("<xades:Cert>").count(),
            3,
            "firmante, subordinada y raíz"
        );
        assert!(s.contains("<xades:SigningTime>2026-12-18T10:31:00.250-05:00</xades:SigningTime>"));
        assert!(s.contains(fe_crypto::xades::POLITICA_URL));
        assert!(s.contains(fe_crypto::xades::POLITICA_HASH_SHA256));
        assert!(s.contains("<xades:ClaimedRole>supplier</xades:ClaimedRole>"));
        // Ninguna declaración nueva: ds y xades vienen de la raíz.
        assert!(s.contains("<ds:Signature Id=\"xmldsig-"));
        // El UBL sigue leyéndose igual y el CUFE se verifica igual.
        let raiz = fe_ubl::leer::leer(s).unwrap();
        assert!(diferencias(&raiz, m.documento()).is_empty(), "{nombre}");

        escribir(&format!("{nombre}.xml"), f.xml());
        tipos.insert(raiz.nombre.clone());
        if nombre == "factura-contingencia-03" {
            tipos.insert("contingencia".to_owned());
        }
    }
    let esperado: std::collections::BTreeSet<String> =
        ["Invoice", "CreditNote", "DebitNote", "contingencia"]
            .into_iter()
            .map(str::to_owned)
            .collect();
    assert_eq!(tipos, esperado);
}

#[test]
fn casos_negativos() {
    let pki = PkiPruebas::global();
    let ancla = pki.ancla();
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let pos = x.posicion_firma().unwrap();
    let firmada = x
        .firmar(&pki.firmador(&pki.vigente).unwrap(), &opciones())
        .unwrap();

    // 1. Un byte alterado después de firmar (un total): digest del documento.
    let alterado = alterar_digito(firmada.xml(), "<cbc:PayableAmount");
    assert_eq!(
        verificar_firma_con(&alterado, &ancla, &verificacion()),
        Err(ErrorFirma::Digest("documento"))
    );
    escribir("negativos/byte-alterado.xml", &alterado);

    // 2. Digest de SignedProperties cambiado.
    let sp = alterar_digest_signedprops(firmada.xml());
    assert_eq!(
        verificar_firma_con(&sp, &ancla, &verificacion()),
        Err(ErrorFirma::Digest("SignedProperties"))
    );
    escribir("negativos/digest-signedprops.xml", &sp);

    // 3. Certificado vencido: firmado en 2020, dentro de su validez.
    let vencido = fe_crypto::firmar_enveloped(
        x.xml(),
        pos,
        None,
        &pki.firmador(&pki.vencido).unwrap(),
        &OpcionesFirma::en(INSTANTE_VENCIDO),
    )
    .unwrap();
    assert!(matches!(
        verificar_firma_con(&vencido, &ancla, &verificacion()),
        Err(ErrorFirma::Certificado(ErrorCertificado::NoVigente { .. }))
    ));
    escribir("negativos/certificado-vencido.xml", &vencido);
    // ... y hoy no se puede firmar con él.
    assert!(matches!(
        x.firmar(&pki.firmador(&pki.vencido).unwrap(), &opciones()),
        Err(ErrorFirma::Certificado(ErrorCertificado::NoVigente { .. }))
    ));

    // 4. Certificado revocado (CRL de la subordinada).
    let revocado = x
        .firmar(&pki.firmador(&pki.revocado).unwrap(), &opciones())
        .unwrap();
    assert!(matches!(
        verificar_firma_con(revocado.xml(), &ancla, &verificacion()),
        Err(ErrorFirma::Certificado(ErrorCertificado::Revocado { .. }))
    ));
    escribir("negativos/certificado-revocado.xml", revocado.xml());

    // 5. Sin no repudio (ZD07): solo verificación propia (xmlsec1 no lo mira).
    let sin_nr = x
        .firmar(&pki.firmador(&pki.sin_no_repudio).unwrap(), &opciones())
        .unwrap();
    assert_eq!(
        verificar_firma_con(sin_nr.xml(), &ancla, &verificacion()),
        Err(ErrorFirma::Certificado(ErrorCertificado::UsoDeLlave))
    );

    // 6. Raíz desconocida.
    let otra = PkiPruebas::nueva().unwrap();
    assert_eq!(
        verificar_firma_con(firmada.xml(), &otra.ancla(), &verificacion()),
        Err(ErrorFirma::Certificado(ErrorCertificado::CadenaNoConfiable))
    );
}

#[test]
fn fecha_de_firma_igual_a_issue_date() {
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    // 2026-12-19 00:00:01 en Bogotá ya es otro día (FAD09e).
    let otro_dia = OpcionesFirma::en(datetime!(2026-12-19 05:00:01 UTC));
    assert_eq!(
        x.firmar(&firmador, &otro_dia),
        Err(ErrorFirma::FechaEmisionDistinta)
    );
    // 2026-12-19 04:59:59 UTC = 2026-12-18 23:59:59 en Bogotá: válido.
    assert!(
        x.firmar(
            &firmador,
            &OpcionesFirma::en(datetime!(2026-12-19 04:59:59 UTC))
        )
        .is_ok()
    );
    // La verificación rechaza un SigningTime futuro (DC24).
    let f = x.firmar(&firmador, &opciones()).unwrap();
    assert_eq!(
        verificar_firma_con(
            f.xml(),
            &pki.ancla(),
            &OpcionesVerificacion::en(datetime!(2026-12-18 10:00:00 -5))
        ),
        Err(ErrorFirma::FechaFirmaFutura)
    );
}

#[test]
fn rol_tercero_e_ids_propios() {
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let op = OpcionesFirma {
        rol: RolFirmante::Tercero,
        id: Some("xmldsig-prueba".into()),
        ..opciones()
    };
    let f = x.firmar(&firmador, &op).unwrap();
    let s = std::str::from_utf8(f.xml()).unwrap();
    for id in [
        "xmldsig-prueba",
        "xmldsig-prueba-ref0",
        "xmldsig-prueba-keyinfo",
        "xmldsig-prueba-signedprops",
        "xmldsig-prueba-sigvalue",
    ] {
        assert!(s.contains(&format!("Id=\"{id}\"")), "{id}");
    }
    let v = verificar_firma_con(f.xml(), &pki.ancla(), &verificacion()).unwrap();
    assert_eq!(v.rol, RolFirmante::Tercero);
}

#[test]
fn firma_asincrona_en_el_pool() {
    let pki = PkiPruebas::global();
    let firmador: std::sync::Arc<dyn fe_crypto::Signer> =
        std::sync::Arc::new(pki.firmador(&pki.vigente).unwrap());
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let f = rt.block_on(x.firmar_async(firmador, opciones())).unwrap();
    verificar_firma_con(f.xml(), &pki.ancla(), &verificacion()).unwrap();
}

#[test]
fn debug_no_muestra_el_xml() {
    let pki = PkiPruebas::global();
    let (_, m) = muestras().into_iter().next().unwrap();
    let f = m
        .generar()
        .unwrap()
        .firmar(&pki.firmador(&pki.vigente).unwrap(), &opciones())
        .unwrap();
    let d = format!("{f:?}");
    assert!(d.contains("XmlFirmado") && !d.contains("<"), "{d}");
}

/// `ApplicationResponse` de prueba con la forma del de la DIAN (sin firma).
fn respuesta_dian(numero: &str, uuid: &str) -> Vec<u8> {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="no"?>"#,
            r#"<ApplicationResponse xmlns="urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2" "#,
            r#"xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2" "#,
            r#"xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">"#,
            "\r\n<cbc:UBLVersionID>UBL 2.1</cbc:UBLVersionID><cbc:ID>8001</cbc:ID>",
            "<cbc:IssueDate>2026-12-18</cbc:IssueDate><cbc:IssueTime>10:31:05-05:00</cbc:IssueTime>",
            "<cac:DocumentResponse><cac:Response><cbc:ResponseCode>02</cbc:ResponseCode>",
            "<cbc:Description>Documento validado por la DIAN</cbc:Description></cac:Response>",
            "<cac:DocumentReference><cbc:ID>{}</cbc:ID><cbc:UUID>{}</cbc:UUID></cac:DocumentReference>",
            "</cac:DocumentResponse></ApplicationResponse>"
        ),
        numero, uuid
    )
    .into_bytes()
}

/// Instante del contenedor: el de la validación de la DIAN.
const INSTANTE_AD: OffsetDateTime = datetime!(2026-12-18 10:31:05 -5);

#[test]
fn attached_document_firmado_y_verificado() {
    use fe_ubl::attached::{contenidos, generar_attached_document, leer_validacion};
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let ancla = pki.ancla();
    for (nombre, m) in muestras() {
        let f = m.generar().unwrap().firmar(&firmador, &opciones()).unwrap();
        let raiz = fe_ubl::leer::leer(std::str::from_utf8(f.xml()).unwrap()).unwrap();
        let numero = raiz.texto_en(&["ID"]).unwrap().to_owned();
        let ar = respuesta_dian(&numero, f.cufe().as_str());
        let v = leer_validacion(&ar).unwrap();
        assert_eq!(v.instante, INSTANTE_AD);
        assert_eq!(v.codigo, "02");

        let ad = generar_attached_document(f.xml(), &ar, &numero, v.instante).unwrap();
        let firmado = ad.firmar(&firmador).unwrap();
        // Determinista: los mismos datos dan los mismos bytes.
        let otra = generar_attached_document(f.xml(), &ar, &numero, v.instante)
            .unwrap()
            .firmar(&firmador)
            .unwrap();
        assert_eq!(firmado, otra, "{nombre}");

        let vf = verificar_firma_con(&firmado, &ancla, &verificacion())
            .unwrap_or_else(|e| panic!("{nombre}: {e}"));
        assert_eq!(vf.instante_firma, INSTANTE_AD);
        // La factura dentro del CDATA es byte a byte la firmada.
        let (doc, resp) = contenidos(&firmado).unwrap();
        assert_eq!(doc, f.xml(), "{nombre}");
        assert_eq!(resp, ar, "{nombre}");
        // Y sigue verificando por sí sola.
        verificar_firma_con(&doc, &ancla, &verificacion()).unwrap();

        let s = std::str::from_utf8(&firmado).unwrap();
        for esperado in [
            "<cbc:CustomizationID>Documentos adjuntos</cbc:CustomizationID>",
            "<cbc:ProfileID>Factura Electrónica de Venta</cbc:ProfileID>",
            "<cbc:DocumentType>Contenedor de Factura Electrónica</cbc:DocumentType>",
            "<cbc:DocumentType>ApplicationResponse</cbc:DocumentType>",
            "<cbc:ValidationResultCode>02</cbc:ValidationResultCode>",
            "<cbc:IssueDate>2026-12-18</cbc:IssueDate><cbc:IssueTime>10:31:05-05:00</cbc:IssueTime>",
            "<cbc:MimeCode>text/xml</cbc:MimeCode><cbc:EncodingCode>UTF-8</cbc:EncodingCode>",
        ] {
            assert!(s.contains(esperado), "{nombre}: {esperado}");
        }
        assert!(s.contains(&format!(
            "<cbc:ParentDocumentID>{numero}</cbc:ParentDocumentID>"
        )));
        // La del contenedor y la de la factura (texto dentro del CDATA).
        assert_eq!(s.matches("<ds:Signature ").count(), 2);
        let raiz_ad = fe_ubl::leer::leer(s).unwrap();
        assert_eq!(raiz_ad.nombre, "AttachedDocument");
        escribir(&format!("attached-{nombre}.xml"), &firmado);
        // El documento firmado que va adentro, para comparar byte a byte.
        escribir(&format!("cdata/{nombre}.xml"), f.xml());

        if nombre == "factura-iva-juridica" {
            // Negativo: un byte de la factura dentro del CDATA alterado.
            let alterado = alterar_digito(&firmado, "<cbc:PayableAmount");
            assert_eq!(
                verificar_firma_con(&alterado, &ancla, &verificacion()),
                Err(ErrorFirma::Digest("documento"))
            );
            escribir("negativos/attached-cdata-alterado.xml", &alterado);
        }
    }
}

#[test]
fn attached_document_rechaza_respuesta_ajena_y_parte_el_cdata() {
    use fe_ubl::attached::{ErrorAttached, generar_attached_document};
    let pki = PkiPruebas::global();
    let (_, m) = muestras().into_iter().next().unwrap();
    let f = m
        .generar()
        .unwrap()
        .firmar(&pki.firmador(&pki.vigente).unwrap(), &opciones())
        .unwrap();
    let ajena = respuesta_dian("X1", &"a".repeat(96));
    assert!(matches!(
        generar_attached_document(f.xml(), &ajena, "1", INSTANTE_AD),
        Err(ErrorAttached::RespuestaDeOtroDocumento)
    ));
    // Un `]]>` en el contenido ya no se rechaza: se parte entre dos
    // secciones CDATA y se recupera byte a byte.
    let mut ar = respuesta_dian("X1", f.cufe().as_str());
    ar.extend_from_slice(b"<!-- ]]> -->");
    let ad = generar_attached_document(f.xml(), &ar, "1", INSTANTE_AD).unwrap();
    let (doc, ar2) = fe_ubl::attached::contenidos(ad.xml()).unwrap();
    assert_eq!(doc, f.xml());
    assert_eq!(ar2, ar);
    // Contenedor anterior a la factura (AE05).
    let ar = respuesta_dian("X1", f.cufe().as_str());
    assert!(
        generar_attached_document(f.xml(), &ar, "1", datetime!(2026-12-17 10:00:00 -5)).is_err()
    );
}

/// Eventos RADIAN 030-034 firmados con la misma PKI del proceso (paso
/// `firma`: `xmlsec1` y XSD `UBL-ApplicationResponse-2.1.xsd`).
#[test]
fn eventos_radian_firmados() {
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    for tipo in fe_domain::radian::TipoEvento::TODOS {
        let x = fe_ubl::evento::generar_evento(&datos_evento(tipo), &pin()).unwrap();
        let f = x
            .firmar(&firmador, &OpcionesFirma::en(INSTANTE_EVENTO))
            .unwrap();
        let v = verificar_firma_con(f.xml(), &pki.ancla(), &verificacion())
            .unwrap_or_else(|e| panic!("{tipo}: {e}"));
        assert_eq!(v.rol, RolFirmante::Facturador);
        fe_ubl::evento::verificar_cude_evento(f.xml(), &pin()).unwrap();
        escribir(&format!("evento-{tipo}.xml"), f.xml());
    }
}

/// Buzón: un `AttachedDocument` de proveedor se analiza; las
/// inconsistencias (otro CUFE en el AR, AR no validado, una sola parte)
/// se rechazan.
#[test]
fn recepcion_analiza_attached_de_proveedor() {
    use fe_ubl::attached::generar_attached_document;
    use fe_ubl::recepcion::{ErrorRecepcion, analizar_attached};
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    let (_, m) = muestras().into_iter().next().unwrap();
    let f = m.generar().unwrap().firmar(&firmador, &opciones()).unwrap();
    let numero = m.encabezado().numero.clone();
    let ar = respuesta_dian(&numero, f.cufe().as_str());
    let ad = generar_attached_document(f.xml(), &ar, &numero, INSTANTE_AD)
        .unwrap()
        .firmar(&firmador)
        .unwrap();
    let r = analizar_attached(&ad).unwrap();
    assert_eq!(r.cufe, f.cufe().as_str());
    assert_eq!(r.numero, numero);
    assert_eq!(r.xml_factura, f.xml());
    assert_eq!(
        r.nit_proveedor,
        m.encabezado().emisor.identificacion.numero()
    );
    assert_eq!(
        r.doc_adquirente,
        m.encabezado().adquirente.identificacion.numero()
    );
    assert!(!format!("{r:?}").contains("<Invoice"));
    assert_eq!(r.tipo_doc_proveedor, "31");
    assert!(matches!(r.tipo_org_proveedor.as_str(), "1" | "2"));
    r.validar_campos().unwrap();
    // Datos de terceros fuera de rango: rechazo (422), no error de base.
    for (campo, malo) in [
        ("numero", "A".repeat(51)),
        ("numero", "FE 1".to_owned()),
        ("nit", "900-108".to_owned()),
        ("total", "1000000000000000000.00".to_owned()),
        ("total", "-1".to_owned()),
        ("total", "abc".to_owned()),
        ("moneda", "cop".to_owned()),
    ] {
        let mut x = r.clone();
        match campo {
            "numero" => x.numero = malo,
            "nit" => x.nit_proveedor = malo,
            "total" => x.valor_total = malo,
            _ => x.moneda = malo,
        }
        assert!(x.validar_campos().is_err(), "{campo}");
    }
    let mut x = r.clone();
    x.numero = "FE_2026-1".to_owned();
    x.valor_total = "999999999999999999.99".to_owned();
    x.validar_campos().unwrap();

    // Copia de la DIAN (GetXmlByDocumentKey): igual byte a byte, o igual
    // re-serializada (otra declaración XML); con otro contenido, no.
    use fe_ubl::recepcion::mismo_documento;
    mismo_documento(f.xml(), f.xml()).unwrap();
    let s = std::str::from_utf8(f.xml()).unwrap();
    let sin_decl = s.split_once("?>").map_or(s, |(_, r)| r.trim_start());
    mismo_documento(f.xml(), sin_decl.as_bytes()).unwrap();
    // Otra factura firmada a la que se le pone el CUFE de la recibida: el
    // digest del documento la delata.
    let (_, m2) = muestras().into_iter().nth(1).unwrap();
    let otra = m2
        .generar()
        .unwrap()
        .firmar(&firmador, &opciones())
        .unwrap();
    let otra_txt = std::str::from_utf8(otra.xml()).unwrap();
    assert!(mismo_documento(f.xml(), otra.xml()) == Err("cufe-distinto"));
    let suplantada = otra_txt.replace(otra.cufe().as_str(), f.cufe().as_str());
    assert_eq!(
        mismo_documento(f.xml(), suplantada.as_bytes()),
        Err("contenido-distinto")
    );

    // Señuelo: el proveedor mete un `ds:Reference URI=""` con el digest
    // real (el de la copia de la DIAN) en la extensión DIAN, antes de la
    // firma, y firma esa versión. La firma es válida, pero el digest
    // recalculado la delata.
    let real =
        fe_crypto::xades::digest_documento(f.xml(), fe_crypto::xades::DIGEST_SHA256).unwrap();
    let g = m.generar().unwrap();
    let base = std::str::from_utf8(g.xml()).unwrap();
    let ancla = "<ext:ExtensionContent>";
    let i = base.find(ancla).unwrap() + ancla.len();
    let senuelo = format!(
        "<ds:Reference xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"\"><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
        real.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let inflada = format!("{}{senuelo}{}", &base[..i], &base[i..]);
    let r = fe_ubl::RANURA_FIRMA;
    let pos = inflada.find(r).unwrap() + "<ext:ExtensionContent>".len();
    let inflada = fe_crypto::firmar_enveloped(
        inflada.as_bytes(),
        pos,
        Some(g.fecha_emision()),
        &firmador,
        &opciones(),
    )
    .unwrap();
    let v = fe_crypto::verificar_firma_con(&inflada, &pki.ancla(), &verificacion()).unwrap();
    assert_ne!(v.digest_documento, real);
    assert_eq!(
        mismo_documento(&inflada, f.xml()),
        Err("contenido-distinto")
    );
    // El digest validado que expone la verificación es el recalculado.
    let vf = fe_crypto::verificar_firma_con(f.xml(), &pki.ancla(), &verificacion()).unwrap();
    assert_eq!(vf.digest_documento, real);

    // AR de otro documento: el contenedor no lo deja armar; a mano sí.
    let otro = "0".repeat(96);
    let ad_mal = String::from_utf8(ad.clone()).unwrap().replacen(
        &format!(
            "<cbc:UUID>{}</cbc:UUID></cac:DocumentReference></cac:DocumentResponse>",
            f.cufe().as_str()
        ),
        &format!("<cbc:UUID>{otro}</cbc:UUID></cac:DocumentReference></cac:DocumentResponse>"),
        1,
    );
    assert_eq!(
        analizar_attached(ad_mal.as_bytes()).unwrap_err(),
        ErrorRecepcion::CufeInconsistente
    );
    let ad_rech = String::from_utf8(ad.clone()).unwrap().replacen(
        "<cbc:ResponseCode>02</cbc:ResponseCode>",
        "<cbc:ResponseCode>04</cbc:ResponseCode>",
        1,
    );
    assert!(matches!(
        analizar_attached(ad_rech.as_bytes()),
        Err(ErrorRecepcion::NoValidada(_))
    ));
    // Un evento o una factura sueltos no son un contenedor.
    assert!(analizar_attached(f.xml()).is_err());
    let dtd = b"<?xml version=\"1.0\"?><!DOCTYPE AttachedDocument [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><AttachedDocument>&e;</AttachedDocument>";
    assert!(matches!(
        analizar_attached(dtd),
        Err(ErrorRecepcion::Lectura(_))
    ));
}
