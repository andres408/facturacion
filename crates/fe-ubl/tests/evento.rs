//! Eventos RADIAN (`ApplicationResponse` 030-034): generación, CUDE,
//! lectura, firma y casos inválidos.
//!
//! Con `FE_UBL_XML_SALIDA=<dir>` escribe `evento-0xx.xml` y su copia con
//! firma simulada (paso `xsd`). Los firmados para `xmlsec1` los escribe
//! `tests/firma.rs` (misma PKI de prueba del proceso).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod comun;

use comun::*;
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::xades::{OpcionesFirma, OpcionesVerificacion, RolFirmante, verificar_firma_con};
use fe_domain::FechaHora;
use fe_domain::radian::{ConceptoReclamo, TipoEvento};
use fe_ubl::ErrorVerificacion;
use fe_ubl::evento::{generar_evento, leer_evento, verificar_cude_evento};
use time::OffsetDateTime;

fn salida(var: &str) -> Option<std::path::PathBuf> {
    std::env::var_os(var).map(std::path::PathBuf::from)
}

#[test]
fn eventos_generados_leidos_y_firmados() {
    let pki = PkiPruebas::global();
    let firmador = pki.firmador(&pki.vigente).unwrap();
    for tipo in TipoEvento::TODOS {
        let d = datos_evento(tipo);
        let x = generar_evento(&d, &pin()).unwrap_or_else(|e| panic!("{tipo}: {e}"));
        let s = std::str::from_utf8(x.xml()).unwrap();
        // Canónico (la firma digiere los bytes).
        assert_eq!(
            fe_crypto::c14n::c14n(x.xml()).unwrap(),
            sin_declaracion(x.xml()),
            "{tipo}"
        );
        assert!(s.contains("<cbc:CustomizationID>1</cbc:CustomizationID>"));
        assert!(s.contains(fe_ubl::evento::PERFIL_EVENTO));
        assert!(s.contains(&format!("searchqr?documentkey={CUFE_EVENTO}")));
        let leido = leer_evento(x.xml()).unwrap();
        assert_eq!(leido.tipo, tipo);
        assert_eq!(leido.cude, x.cufe().as_str());
        assert_eq!(leido.cufe_referencia, CUFE_EVENTO);
        assert_eq!(leido.emision, INSTANTE_EVENTO);
        assert_eq!(
            verificar_cude_evento(x.xml(), &pin()).unwrap().cude,
            leido.cude
        );
        if let Some(dir) = salida("FE_UBL_XML_SALIDA") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("evento-{tipo}.xml")), x.xml()).unwrap();
            std::fs::write(
                dir.join(format!("evento-{tipo}.firma-simulada.xml")),
                con_firma_simulada(&x),
            )
            .unwrap();
        }
        let f = x
            .firmar(&firmador, &OpcionesFirma::en(INSTANTE_EVENTO))
            .unwrap();
        let v = verificar_firma_con(
            f.xml(),
            &pki.ancla(),
            &OpcionesVerificacion::en(OffsetDateTime::now_utc()),
        )
        .unwrap_or_else(|e| panic!("{tipo}: {e}"));
        assert_eq!(v.rol, RolFirmante::Facturador);
        assert_eq!(verificar_cude_evento(f.xml(), &pin()).unwrap().tipo, tipo);
    }
}

#[test]
fn contenido_por_tipo() {
    let r = generar_evento(&datos_evento(TipoEvento::Reclamo), &pin()).unwrap();
    let s = std::str::from_utf8(r.xml()).unwrap();
    assert!(s.contains(
        "<cbc:ResponseCode listID=\"02\" name=\"Mercancía no entregada\">031</cbc:ResponseCode>"
    ));
    assert_eq!(
        leer_evento(r.xml()).unwrap().concepto,
        Some(ConceptoReclamo::MercanciaNoEntregada)
    );
    let a = generar_evento(&datos_evento(TipoEvento::Acuse), &pin()).unwrap();
    let s = std::str::from_utf8(a.xml()).unwrap();
    assert!(
        s.contains("<cac:IssuerParty><cac:Person><cbc:ID schemeName=\"13\">1098765432</cbc:ID>")
    );
    let t = generar_evento(&datos_evento(TipoEvento::AceptacionTacita), &pin()).unwrap();
    let s = std::str::from_utf8(t.xml()).unwrap();
    assert!(s.contains("<cbc:Note>Manifiesto bajo la gravedad de juramento"));
    assert!(s.contains("<cbc:RegistrationName>Unidad Administrativa Especial"));
    assert!(s.contains("schemeID=\"4\""));
    let l = leer_evento(t.xml()).unwrap();
    assert_eq!(l.doc_receptor, "800197268");
    assert_eq!(l.nit_emisor, "900373972");
}

#[test]
fn datos_obligatorios() {
    let mut d = datos_evento(TipoEvento::ReciboBien);
    d.persona = None;
    assert!(generar_evento(&d, &pin()).is_err());
    let mut d = datos_evento(TipoEvento::Reclamo);
    d.concepto = None;
    assert!(generar_evento(&d, &pin()).is_err());
    let mut d = datos_evento(TipoEvento::AceptacionExpresa);
    d.concepto = Some(ConceptoReclamo::DocumentoInconsistente);
    assert!(generar_evento(&d, &pin()).is_err());
    let mut d = datos_evento(TipoEvento::AceptacionTacita);
    d.notas.clear();
    assert!(generar_evento(&d, &pin()).is_err());
}

#[test]
fn cude_alterado_o_pin_distinto() {
    let x = generar_evento(&datos_evento(TipoEvento::AceptacionExpresa), &pin()).unwrap();
    let otro = fe_crypto::PinSoftware::nuevo("99999".into()).unwrap();
    assert!(matches!(
        verificar_cude_evento(x.xml(), &otro),
        Err(ErrorVerificacion::NoCoincide { .. })
    ));
    let s = std::str::from_utf8(x.xml()).unwrap().replace(
        "<cbc:ID>SETP990000001</cbc:ID>",
        "<cbc:ID>SETP990000002</cbc:ID>",
    );
    assert!(verificar_cude_evento(s.as_bytes(), &pin()).is_err());
    // DTD / entidades: rechazados por el lector.
    let dtd = format!(
        "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{}",
        std::str::from_utf8(sin_declaracion(x.xml())).unwrap()
    );
    assert!(leer_evento(dtd.as_bytes()).is_err());
}

/// Ejemplo `030 - Acuse_ReciboFEV.xml` de la caja: se lee y su CUDE
/// reproduce con el PIN público del ejemplo **usando los NIT de su primera
/// `cbc:Note`** (errata: las partes del XML traen otros NIT; con ellos no
/// reproduce). Los ejemplos 031-034 traen un CUDE de relleno.
#[test]
fn ejemplo_030_de_la_caja() {
    let ruta = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/dian/caja/Ejemplificaciones/XMLs de ejemplo/Eventos RADIAN/030 - Acuse_ReciboFEV.xml"
    );
    let xml = std::fs::read(ruta).unwrap();
    let ev = leer_evento(&xml).unwrap();
    assert_eq!(ev.tipo, TipoEvento::Acuse);
    assert_eq!(ev.numero, "ACR0021");
    let pin_ejemplo = fe_crypto::PinSoftware::nuevo("20191".into()).unwrap();
    // Con los NIT de las partes: no coincide (errata del ejemplo).
    assert!(verificar_cude_evento(&xml, &pin_ejemplo).is_err());
    let cude = fe_crypto::cude_evento(
        &fe_crypto::DatosCudeEvento {
            numero: &ev.numero,
            emision: FechaHora::nueva(ev.emision).unwrap(),
            nit_emisor: "900373987",
            doc_receptor: "900373981",
            codigo_respuesta: "030",
            id_referencia: &ev.id_referencia,
            tipo_referencia: &ev.tipo_referencia,
        },
        &pin_ejemplo,
    )
    .unwrap();
    assert_eq!(cude.as_str(), ev.cude);
}

/// `cbc:Note` nunca lleva la cadena del CUDE (con o sin PIN) ni el PIN: el
/// ejemplo `030` de la caja de herramientas trae la cadena con el PIN en
/// su primera nota; el generador no lo copia. El PIN tampoco aparece en
/// ninguna otra parte del XML.
#[test]
fn notas_sin_cadena_del_cude_ni_pin() {
    use fe_crypto::DatosCudeEvento;
    const PIN_UNICO: &str = "PINunicoNOhex";
    let pin = fe_crypto::PinSoftware::nuevo(PIN_UNICO.to_owned()).unwrap();
    for tipo in TipoEvento::TODOS {
        let mut d = datos_evento(tipo);
        d.notas.push("nota libre del cliente".into());
        let x = generar_evento(&d, &pin).unwrap();
        let s = std::str::from_utf8(x.xml()).unwrap();
        assert!(!s.contains(PIN_UNICO), "{tipo}: el PIN aparece en el XML");
        let l = leer_evento(x.xml()).unwrap();
        let cadena = DatosCudeEvento {
            numero: &l.numero,
            emision: FechaHora::nueva(l.emision).unwrap(),
            nit_emisor: &l.nit_emisor,
            doc_receptor: &l.doc_receptor,
            codigo_respuesta: tipo.codigo(),
            id_referencia: &l.id_referencia,
            tipo_referencia: &l.tipo_referencia,
        }
        .cadena_publica();
        assert_eq!(
            fe_crypto::cude_evento(
                &DatosCudeEvento {
                    numero: &l.numero,
                    emision: FechaHora::nueva(l.emision).unwrap(),
                    nit_emisor: &l.nit_emisor,
                    doc_receptor: &l.doc_receptor,
                    codigo_respuesta: tipo.codigo(),
                    id_referencia: &l.id_referencia,
                    tipo_referencia: &l.tipo_referencia,
                },
                &pin
            )
            .unwrap()
            .as_str(),
            l.cude,
            "{tipo}: la cadena reconstruida debe ser la del CUDE"
        );
        let raiz = fe_ubl::leer::leer(s).unwrap();
        let notas: Vec<&str> = raiz
            .hijos
            .iter()
            .filter(|n| n.nombre == "Note")
            .map(|n| n.texto.as_str())
            .collect();
        assert!(!notas.is_empty(), "{tipo}");
        for n in notas {
            assert!(!n.contains(&cadena), "{tipo}: nota con la cadena del CUDE");
            assert!(!n.contains(PIN_UNICO), "{tipo}: nota con el PIN");
            // Ni un prefijo largo de la cadena (número + fecha + hora).
            assert!(!n.contains(&cadena[..cadena.len().min(30)]), "{tipo}");
        }
    }
}
