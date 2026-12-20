//! Lectura de las respuestas de ejemplo del anexo técnico 1.9 (§7,
//! pág. 327-359), transcritas en `tests/fixtures/anexo/`.
//!
//! Correcciones de la transcripción (artefactos de la extracción del PDF,
//! no cambios de forma): comillas tipográficas por rectas, `http:/` por
//! `http://`, texto superpuesto en algunos elementos (p. ej.
//! `<w331orcentaame>`), prefijos `b:` sin declarar (se declara `xmlns:b`
//! como en los demás ejemplos), `i:nil="true"`, y los `XmlBase64Bytes`
//! truncados (`PD94bWwg...==`, `xmlbase64`) por el Base64 completo de
//! `<?xml ...?><ApplicationResponse/>` (el anexo muestra solo el inicio).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fe_dian::{CodigoEstado, EstadoZip, Metodo, Respuesta, TipoMensaje, analizar_respuesta};
use secrecy::ExposeSecret as _;

fn fixture(nombre: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/anexo")
        .join(nombre);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

const AR: &[u8] =
    b"<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"no\"?><ApplicationResponse/>";

#[test]
fn send_bill_sync_rechazado_pag_336() {
    let r = analizar_respuesta(Metodo::SendBillSync, &fixture("send-bill-sync-pag-336.xml"));
    let Ok(Respuesta::Dian(r)) = r else {
        panic!("{r:?}")
    };
    assert!(!r.es_valido);
    assert_eq!(r.codigo, CodigoEstado::ConErrores);
    assert_eq!(r.codigo_texto, "99");
    assert_eq!(r.errores.len(), 4);
    assert_eq!(r.reglas_rechazo(), vec!["AC38b", "ZB01", "AA08d", "AA09"]);
    assert!(!r.aceptado());
    assert_eq!(r.application_response.as_deref(), Some(AR));
    assert_eq!(
        r.clave_documento.as_deref(),
        Some("A08f2283e5dd6c1878e6ea9ec3a695a9431c924e1086607f6ae7123d081af7b88")
    );
    assert_eq!(
        r.nombre_archivo.as_deref(),
        Some("invoice-1-firmado-SHA256")
    );
    assert_eq!(r.mensaje, "", "StatusMessage nil");
}

#[test]
fn get_status_aceptado_pag_340() {
    let r = analizar_respuesta(Metodo::GetStatus, &fixture("get-status-pag-340.xml"));
    let Ok(Respuesta::Dian(r)) = r else {
        panic!("{r:?}")
    };
    // El ejemplo trae StatusCode "0" (no "00").
    assert_eq!(r.codigo, CodigoEstado::Procesado);
    assert!(r.aceptado());
    assert!(r.errores.is_empty());
    assert_eq!(r.mensaje, "Procesado Correctamente.");
}

#[test]
fn get_status_zip_con_notificaciones_pag_344() {
    let r = analizar_respuesta(Metodo::GetStatusZip, &fixture("get-status-zip-pag-344.xml"));
    let Ok(Respuesta::Zip(EstadoZip::Terminado(v))) = r else {
        panic!("{r:?}")
    };
    assert_eq!(v.len(), 1);
    let d = &v[0];
    assert!(d.aceptado(), "las notificaciones no impiden la validación");
    assert_eq!(d.errores.len(), 2);
    assert!(
        d.errores
            .iter()
            .all(|m| m.tipo == TipoMensaje::Notificacion)
    );
    assert!(d.reglas_rechazo().is_empty());
    assert_eq!(d.clave_documento.as_ref().map(String::len), Some(96));
}

#[test]
fn lotes_pag_327_y_332() {
    let r = analizar_respuesta(
        Metodo::SendBillAsync,
        &fixture("send-bill-async-pag-327.xml"),
    );
    let Ok(Respuesta::Lote(l)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        l.zip_key.as_deref(),
        Some("8b1849d4-884b-4245-9094-08e76be927a3")
    );
    assert_eq!(l.errores.len(), 1);
    assert_eq!(l.errores[0].archivo, "invoice-2-firmado-SHA256");
    assert_eq!(l.errores[0].mensaje, "Tipo de documento 2 no implementado.");

    let r = analizar_respuesta(
        Metodo::SendTestSetAsync,
        &fixture("send-test-set-async-pag-332.xml"),
    );
    let Ok(Respuesta::Lote(l)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        l.zip_key.as_deref(),
        Some("358f9538-1f80-4ed5-a3f6-aaa1ef36bebd")
    );
    assert!(l.errores.is_empty(), "ErrorMessageList nil");
}

#[test]
fn evento_rechazado_pag_350() {
    let r = analizar_respuesta(
        Metodo::SendEventUpdateStatus,
        &fixture("send-event-update-status-pag-350.xml"),
    );
    let Ok(Respuesta::Dian(r)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(r.codigo, CodigoEstado::ConErrores);
    assert_eq!(
        r.reglas_rechazo(),
        vec!["AAD08", "AAD07", "AAH15", "ZD07", "FAD06"]
    );
    assert_eq!(r.errores.len(), 6);
}

#[test]
fn xml_por_clave_pag_354() {
    let r = analizar_respuesta(
        Metodo::GetXmlByDocumentKey,
        &fixture("get-xml-by-document-key-pag-354.xml"),
    );
    let Ok(Respuesta::Xml(x)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(x.codigo, "Ok");
    assert_eq!(x.xml.as_deref(), Some(AR));
}

#[test]
fn numeracion_pag_358() {
    let r = analizar_respuesta(
        Metodo::GetNumberingRange,
        &fixture("get-numbering-range-pag-358.xml"),
    );
    let Ok(Respuesta::Numeracion(n)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(n.codigo_operacion, "100");
    assert_eq!(n.rangos.len(), 1);
    let g = &n.rangos[0];
    assert_eq!((g.prefijo.as_str(), g.desde, g.hasta), ("PRE1", 10, 20));
    assert_eq!(g.resolucion, "01234");
    assert_eq!(g.vigencia_hasta, "2020-07-28");
    let clave = g.clave_tecnica_rango.as_ref().unwrap();
    assert_eq!(clave.expose_secret().len(), 40);
    assert!(!format!("{n:?}").contains(clave.expose_secret()));
}

#[test]
fn accion_sin_distinguir_mayusculas_pag_327() {
    // La pág. 327 trae `IwcfDianCustomerServices` (w minúscula).
    let x = fixture("send-bill-async-pag-327.xml");
    assert!(String::from_utf8_lossy(&x).contains("IwcfDianCustomerServices"));
    assert!(analizar_respuesta(Metodo::SendBillAsync, &x).is_ok());
}

#[test]
fn accion_equivocada() {
    // La respuesta de GetStatus no sirve como respuesta de SendBillSync.
    let r = analizar_respuesta(Metodo::SendBillSync, &fixture("get-status-pag-340.xml"));
    assert!(r.is_err());
}
