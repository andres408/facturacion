//! Documentos de terceros para las pruebas RADIAN: factura de un proveedor
//! (con el emisor de la prueba como adquirente) en su `AttachedDocument`, y
//! eventos que el adquirente de una factura propia genera.
//!
//! Todos los valores son ficticios; la firma usa la PKI de prueba.

use fe_crypto::xades::OpcionesFirma;
use fe_crypto::{Ambiente, ClaveTecnica, PinSoftware};
use fe_domain::catalogos::{
    CodigoMedioPago, FormaPago, Moneda, TipoDocumentoIdentidad, TipoFactura, TipoOperacionFactura,
    TipoOrganizacion,
};
use fe_domain::radian::{ConceptoReclamo, TipoEvento};
use fe_domain::{Cuerpo, Encabezado, Factura, FechaHora, Identificacion, MedioPago};
use fe_ubl::evento::{DatosEvento, ParteEvento, PersonaEvento, ReferenciaEvento, generar_evento};
use fe_ubl::{ContextoEmision, Numeracion};
use time::OffsetDateTime;
use time::macros::date;

use super::*;

/// NIT ficticio del proveedor.
pub const NIT_PROVEEDOR: &str = "900108281";
/// Razón social ficticia del proveedor (va cifrada en la base).
pub const NOMBRE_PROVEEDOR: &str = "Proveedor Ficticio Ñ S.A.S.";
/// Clave técnica y PIN ficticios del proveedor.
const CLAVE_PROVEEDOR: &str = "clave-tecnica-ficticia-proveedor";
const PIN_PROVEEDOR: &str = "24680";
/// PIN ficticio del software del adquirente de una factura propia.
const PIN_ADQUIRENTE: &str = "13579";

pub fn ahora() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .to_offset(fe_domain::OFFSET_COLOMBIA)
        .replace_nanosecond(0)
        .unwrap()
}

/// Factura firmada de [`NIT_PROVEEDOR`] para `adquirente`, con un
/// certificado del proveedor.
pub fn factura_proveedor(numero: &str, adquirente: Tercero) -> (Vec<u8>, String) {
    factura_proveedor_con(numero, adquirente, &firmador_proveedor(), "250000.00")
}

/// Firmador con un certificado de [`NIT_PROVEEDOR`].
pub fn firmador_proveedor() -> Arc<dyn fe_crypto::Signer> {
    firmador_de(fe_crypto::pruebas::Titular::Nit(NIT_PROVEEDOR))
}

/// Como [`factura_proveedor`], firmada con `f`.
pub fn factura_proveedor_con(
    numero: &str,
    adquirente: Tercero,
    firma: &Arc<dyn fe_crypto::Signer>,
    precio: &str,
) -> (Vec<u8>, String) {
    let x = generar_proveedor(numero, adquirente, precio);
    let cufe = x.cufe().as_str().to_owned();
    let xml = x
        .firmar(firma.as_ref(), &OpcionesFirma::en(ahora()))
        .unwrap()
        .into_xml();
    (xml, cufe)
}

/// Factura del proveedor (la de la "DIAN") y una versión inflada con el
/// mismo CUFE que lleva, en la extensión DIAN y antes de la firma, un
/// `ds:Reference URI=""` de señuelo con el `DigestValue` de la original;
/// ambas firmadas válidamente por el proveedor. Devuelve (original,
/// inflada, CUFE).
pub fn factura_con_senuelo(numero: &str, adquirente: Tercero) -> (Vec<u8>, Vec<u8>, String) {
    let x = generar_proveedor(numero, adquirente, "250000.00");
    let cufe = x.cufe().as_str().to_owned();
    let firma = firmador_proveedor();
    let original = x
        .firmar(firma.as_ref(), &OpcionesFirma::en(ahora()))
        .unwrap()
        .into_xml();
    let real =
        fe_crypto::xades::digest_documento(&original, fe_crypto::xades::DIGEST_SHA256).unwrap();
    let base = std::str::from_utf8(x.xml()).unwrap();
    let ancla = "<ext:ExtensionContent>";
    let i = base.find(ancla).unwrap() + ancla.len();
    let senuelo = format!(
        "<ds:Reference xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" URI=\"\"><ds:DigestValue>{}</ds:DigestValue></ds:Reference>",
        real.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let inflada = format!("{}{senuelo}{}", &base[..i], &base[i..]);
    let pos = inflada.find(fe_ubl::RANURA_FIRMA).unwrap() + ancla.len();
    let inflada = fe_crypto::firmar_enveloped(
        inflada.as_bytes(),
        pos,
        Some(x.fecha_emision()),
        firma.as_ref(),
        &OpcionesFirma::en(ahora()),
    )
    .unwrap();
    (original, inflada, cufe)
}

fn generar_proveedor(numero: &str, adquirente: Tercero, precio: &str) -> fe_ubl::XmlGenerado {
    let mut proveedor = emisor(NIT_PROVEEDOR);
    proveedor.razon_social = NOMBRE_PROVEEDOR.into();
    let encabezado = Encabezado {
        numero: numero.into(),
        emision: FechaHora::nueva(ahora()).unwrap(),
        moneda: Moneda::COP,
        emisor: proveedor.clone(),
        adquirente,
        medios_pago: vec![MedioPago {
            forma: FormaPago::Credito,
            medio: CodigoMedioPago::try_from("10").unwrap(),
            vencimiento: Some(ahora().date() + time::Duration::days(30)),
        }],
        notas: vec![],
    };
    let cuerpo: Cuerpo = super::cuerpo(precio);
    let f = Factura::nueva(
        encabezado,
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        cuerpo,
    )
    .unwrap();
    let ctx = ContextoEmision {
        ambiente: Ambiente::Pruebas,
        software_id: "00000000-0000-4000-8000-0000000000dd".into(),
        proveedor: proveedor.identificacion.clone(),
        numeracion: Some(Numeracion {
            resolucion: "18760000009".into(),
            vigencia_desde: date!(2019 - 01 - 19),
            vigencia_hasta: date!(2030 - 01 - 19),
            prefijo: Some("FP".into()),
            desde: 1,
            hasta: 1_000_000,
        }),
        periodo: None,
    };
    fe_ubl::generar_factura(
        &f,
        &ctx,
        &ClaveTecnica::nueva(CLAVE_PROVEEDOR.into()).unwrap(),
        &PinSoftware::nuevo(PIN_PROVEEDOR.into()).unwrap(),
    )
    .unwrap()
}

/// `AttachedDocument` firmado del proveedor con el AR que devuelve el
/// simulador (donde la factura queda sembrada como validada).
pub async fn attached_proveedor(en: &Entorno, numero: &str) -> (Vec<u8>, String) {
    let (xml, cufe) = factura_proveedor(numero, emisor(&en.nit));
    en.sim.registrar_factura_externa(&cufe, numero, &xml);
    attached_de(en, &xml, &cufe, numero).await
}

/// `AttachedDocument` de `xml` (ya sembrada en el simulador con su CUFE).
pub async fn attached_de(en: &Entorno, xml: &[u8], cufe: &str, numero: &str) -> (Vec<u8>, String) {
    let cufe = cufe.to_owned();
    let ar = en
        .dian
        .get_status(&cufe)
        .await
        .unwrap()
        .application_response
        .unwrap();
    let ad = fe_ubl::attached::generar_attached_document(xml, &ar, &format!("ad{numero}"), ahora())
        .unwrap()
        .firmar(firmador().as_ref())
        .unwrap();
    (ad, cufe)
}

/// Evento firmado que el adquirente (cédula `doc_emisor`) genera sobre la
/// factura propia `(numero, cufe)` del emisor `nit`.
pub fn evento_adquirente(
    tipo: TipoEvento,
    numero_evento: &str,
    doc_emisor: &str,
    nit: &str,
    numero: &str,
    cufe: &str,
    instante: OffsetDateTime,
) -> Vec<u8> {
    evento_adquirente_con(
        tipo,
        numero_evento,
        doc_emisor,
        nit,
        (numero, cufe),
        instante,
        Ambiente::Pruebas,
        doc_emisor,
    )
}

/// Como [`evento_adquirente`], con otro ambiente y firmado con el
/// certificado de la cédula `firmante`.
#[allow(clippy::too_many_arguments)]
pub fn evento_adquirente_con(
    tipo: TipoEvento,
    numero_evento: &str,
    doc_emisor: &str,
    nit: &str,
    (numero, cufe): (&str, &str),
    instante: OffsetDateTime,
    ambiente: Ambiente,
    firmante: &str,
) -> Vec<u8> {
    let cc =
        Identificacion::nueva(TipoDocumentoIdentidad::CedulaCiudadania, doc_emisor, None).unwrap();
    let d = DatosEvento {
        tipo,
        concepto: (tipo == TipoEvento::Reclamo).then_some(ConceptoReclamo::DocumentoInconsistente),
        numero: numero_evento.into(),
        emision: FechaHora::nueva(instante).unwrap(),
        emisor: ParteEvento {
            razon_social: NOMBRE_ADQ.into(),
            identificacion: cc.clone(),
            tipo_organizacion: TipoOrganizacion::PersonaNatural,
        },
        receptor: ParteEvento {
            razon_social: "Emisor de Pruebas S.A.S.".into(),
            identificacion: emisor(nit).identificacion,
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        },
        referencia: ReferenciaEvento {
            numero: numero.into(),
            cufe: fe_domain::Cufe::try_from(cufe).unwrap(),
            tipo_documento: "01".into(),
        },
        persona: tipo.requiere_persona().then(|| PersonaEvento {
            identificacion: cc,
            nombres: "Zacarías".into(),
            apellidos: "Prueba".into(),
            cargo: None,
            area: None,
        }),
        notas: vec![],
        ambiente,
        software_id: "00000000-0000-4000-8000-0000000000ee".into(),
        proveedor: emisor(NIT_PROVEEDOR).identificacion,
    };
    generar_evento(&d, &PinSoftware::nuevo(PIN_ADQUIRENTE.into()).unwrap())
        .unwrap()
        .firmar(
            firmador_de(fe_crypto::pruebas::Titular::Cedula(firmante)).as_ref(),
            &OpcionesFirma::en(instante),
        )
        .unwrap()
        .into_xml()
}
