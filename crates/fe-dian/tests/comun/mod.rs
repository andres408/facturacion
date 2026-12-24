//! Documentos firmados de prueba y simulador para las pruebas de `fe-dian`.
//!
//! **Secretos:** la clave técnica, el PIN, el SoftwareID y el TestSetId son
//! valores ficticios. Las llaves de la PKI de prueba viven solo en memoria.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::xades::OpcionesFirma;
use fe_crypto::{ClaveTecnica, PinSoftware, Signer};
use fe_dian::simulador::{ConfigSimulador, RangoSimulado, Simulador};
use fe_dian::{
    Ambiente, ClienteDian, ConfigCliente, Destino, DocumentoFirmado, PoliticaReintentos,
};
use fe_domain::catalogos::*;
use fe_domain::{
    Cuerpo, Cufe, Direccion, Encabezado, Factura, FechaHora, Identificacion, Impuesto, Linea,
    MedioPago, NotaCredito, ReferenciaFactura, Tarifa, Tercero, calcular_dv,
};
use fe_ubl::{ContextoEmision, Numeracion};
use rust_decimal::Decimal;
use secrecy::SecretString;
use time::macros::date;
use time::{OffsetDateTime, UtcOffset};

/// Clave técnica ficticia.
pub const CLAVE: &str = "clave-tecnica-ficticia-simulador";
/// PIN ficticio.
pub const PIN: &str = "00000";
/// SoftwareID ficticio.
pub const SOFTWARE_ID: &str = "00000000-0000-4000-8000-0000000000aa";
/// TestSetId ficticio.
pub const TEST_SET_ID: &str = "00000000-0000-4000-8000-0000000000bb";
/// NIT ficticio del facturador.
pub const NIT: &str = "900373076";

pub fn pki() -> &'static PkiPruebas {
    PkiPruebas::global()
}

pub fn firmador() -> Arc<dyn Signer> {
    Arc::new(pki().firmador(&pki().vigente).unwrap())
}

pub fn config_simulador() -> ConfigSimulador {
    ConfigSimulador {
        clave_tecnica_rango: SecretString::from(CLAVE),
        pin: SecretString::from(PIN),
        test_set_id: SecretString::from(TEST_SET_ID),
        software_id: SecretString::from(SOFTWARE_ID),
        nit: NIT.into(),
        ancla: pki().ancla(),
        certificado_cliente: None,
        rango: RangoSimulado {
            resolucion: "18760000001".into(),
            prefijo: "SETP".into(),
            desde: 990_000_000,
            hasta: 995_000_000,
            vigencia_desde: "2019-01-19".into(),
            vigencia_hasta: "2030-01-19".into(),
        },
        rango_contingencia: Some(RangoSimulado {
            resolucion: "18760000099".into(),
            prefijo: "CONT".into(),
            desde: 1,
            hasta: 1000,
            vigencia_desde: "2019-01-19".into(),
            vigencia_hasta: "2030-01-19".into(),
        }),
    }
}

pub async fn simulador() -> Simulador {
    Simulador::iniciar(config_simulador()).await.unwrap()
}

/// Configuración rápida para pruebas: timeouts y esperas cortos.
pub fn config_cliente(sim: &Simulador) -> ConfigCliente {
    let mut c = ConfigCliente::nueva(
        Destino::nuevo(sim.url(), Ambiente::Pruebas).unwrap(),
        vec![sim.ca_tls().clone()],
    );
    c.timeout_conexion = Duration::from_secs(2);
    c.timeout_solicitud = Duration::from_millis(1500);
    c.reintentos = PoliticaReintentos {
        max_intentos: 4,
        base: Duration::from_millis(20),
        maximo: Duration::from_millis(100),
    };
    c.espera_verificacion = Duration::from_millis(10);
    c
}

pub fn cliente(sim: &Simulador) -> ClienteDian {
    ClienteDian::nuevo(config_cliente(sim), firmador()).unwrap()
}

fn d(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

fn nit(numero: &str) -> Identificacion {
    Identificacion::nueva(
        TipoDocumentoIdentidad::Nit,
        numero,
        Some(calcular_dv(numero).unwrap()),
    )
    .unwrap()
}

fn tercero(numero: &str, nombre: &str) -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit(numero),
        razon_social: nombre.into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![ResponsabilidadFiscal::GranContribuyente],
        direccion: Some(Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("11").ok(),
            municipio: Municipio::try_from("11001").ok(),
            linea: "Calle 1 # 2-3".into(),
            codigo_postal: None,
        }),
        correo: None,
    }
}

/// Ahora en Bogotá, sin fracciones de segundo.
pub fn ahora() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .to_offset(UtcOffset::from_hms(-5, 0, 0).unwrap())
        .replace_nanosecond(0)
        .unwrap()
}

fn encabezado(numero: &str) -> Encabezado {
    Encabezado {
        numero: numero.into(),
        emision: FechaHora::nueva(ahora()).unwrap(),
        moneda: Moneda::COP,
        emisor: tercero(NIT, "EMPRESA DE PRUEBAS S.A.S."),
        adquirente: tercero("900108281", "Adquirente de Pruebas S.A.S."),
        medios_pago: vec![MedioPago {
            forma: FormaPago::Contado,
            medio: CodigoMedioPago::try_from("10").unwrap(),
            vencimiento: None,
        }],
        notas: vec![],
    }
}

fn linea(precio: &str) -> Linea {
    Linea {
        descripcion: "Servicio de prueba".into(),
        cantidad: d("1"),
        unidad: UnidadMedida::UNIDAD,
        precio_unitario: d(precio),
        descuentos_cargos: vec![],
        impuestos: vec![Impuesto {
            tributo: Tributo::Iva,
            tarifa: Tarifa::Porcentaje(d("19")),
            base_gravable: None,
        }],
        muestra_gratis: None,
    }
}

pub fn contexto(ambiente: Ambiente) -> ContextoEmision {
    ContextoEmision {
        ambiente,
        software_id: SOFTWARE_ID.into(),
        proveedor: nit(NIT),
        numeracion: Some(Numeracion {
            resolucion: "18760000001".into(),
            vigencia_desde: date!(2019 - 01 - 19),
            vigencia_hasta: date!(2030 - 01 - 19),
            prefijo: Some("SETP".into()),
            desde: 990_000_000,
            hasta: 995_000_000,
        }),
        periodo: None,
    }
}

fn firmar(x: &fe_ubl::XmlGenerado, firmador: &dyn Signer) -> Vec<u8> {
    x.firmar(firmador, &OpcionesFirma::en(ahora()))
        .unwrap()
        .into_xml()
}

/// Factura firmada (`SETP<n>`), con IVA 19 %.
pub fn factura(n: u64, ambiente: Ambiente) -> DocumentoFirmado {
    let numero = format!("SETP{n}");
    let f = Factura::nueva(
        encabezado(&numero),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![linea("100000")],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    let clave = ClaveTecnica::nueva(CLAVE.into()).unwrap();
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let x = fe_ubl::generar_factura(&f, &contexto(ambiente), &clave, &pin).unwrap();
    let xml = firmar(&x, pki().firmador(&pki().vigente).as_ref().unwrap());
    DocumentoFirmado::nuevo(format!("fv{n}.xml"), xml).unwrap()
}

/// Contexto con la numeración de **contingencia** (`CONT1`-`CONT1000`).
pub fn contexto_contingencia() -> ContextoEmision {
    ContextoEmision {
        numeracion: Some(Numeracion {
            resolucion: "18760000099".into(),
            vigencia_desde: date!(2019 - 01 - 19),
            vigencia_hasta: date!(2030 - 01 - 19),
            prefijo: Some("CONT".into()),
            desde: 1,
            hasta: 1000,
        }),
        ..contexto(Ambiente::Pruebas)
    }
}

/// Factura firmada `numero` de tipo `tipo` con el contexto `ctx`; con
/// `sin_referencia` se quita el `AdditionalDocumentReference` antes de
/// firmar (el CUDE no depende de él).
pub fn factura_tipo(
    numero: &str,
    tipo: TipoFactura,
    ctx: &ContextoEmision,
    sin_referencia: bool,
) -> DocumentoFirmado {
    let f = Factura::nueva(
        encabezado(numero),
        tipo,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![linea("100000")],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    let clave = ClaveTecnica::nueva(CLAVE.into()).unwrap();
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let x = if tipo == TipoFactura::Talonario {
        fe_ubl::generar_factura_contingencia(&f, ctx, &pin).unwrap()
    } else {
        fe_ubl::generar_factura(&f, ctx, &clave, &pin).unwrap()
    };
    let firmador = pki().firmador(&pki().vigente).unwrap();
    let xml = if sin_referencia {
        let s = String::from_utf8(x.xml().to_vec()).unwrap();
        let i = s.find("<cac:AdditionalDocumentReference>").unwrap();
        let fin = "</cac:AdditionalDocumentReference>";
        let j = s.find(fin).unwrap() + fin.len();
        let sin = format!("{}{}", &s[..i], &s[j..]).into_bytes();
        let pos = sin
            .windows(fe_ubl::RANURA_FIRMA.len())
            .position(|w| w == fe_ubl::RANURA_FIRMA.as_bytes())
            .unwrap()
            + "<ext:ExtensionContent>".len();
        let op = OpcionesFirma {
            modo: fe_crypto::xades::ModoDigest::BytesCanonicos,
            ..OpcionesFirma::en(ahora())
        };
        fe_crypto::firmar_enveloped(&sin, pos, Some(x.fecha_emision()), &firmador, &op).unwrap()
    } else {
        firmar(&x, &firmador)
    };
    DocumentoFirmado::nuevo(format!("fv-{numero}.xml"), xml).unwrap()
}

/// Nota crédito firmada que referencia `factura`.
pub fn nota_credito(n: u64, factura: &DocumentoFirmado) -> DocumentoFirmado {
    let referencia = ReferenciaFactura {
        numero: factura.numero().into(),
        cufe: Cufe::try_from(factura.cufe()).unwrap(),
        fecha: ahora().date(),
        tipo: TipoFactura::Venta,
    };
    let nota = NotaCredito::nueva(
        encabezado(&format!("NC{n}")),
        TipoOperacionNotaCredito::ConReferencia,
        ConceptoNotaCredito::DevolucionParcial,
        Some(referencia),
        Cuerpo {
            lineas: vec![linea("1000")],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let x = fe_ubl::generar_nota_credito(&nota, &contexto(Ambiente::Pruebas), &pin).unwrap();
    let xml = firmar(&x, pki().firmador(&pki().vigente).as_ref().unwrap());
    DocumentoFirmado::nuevo(format!("nc{n}.xml"), xml).unwrap()
}

/// Cambia un dígito de `cbc:PayableAmount` después de firmar.
pub fn alterar(doc: &DocumentoFirmado) -> DocumentoFirmado {
    let mut v = doc.xml().to_vec();
    let etiqueta = b"<cbc:PayableAmount";
    let i = v
        .windows(etiqueta.len())
        .position(|w| w == etiqueta)
        .unwrap();
    let j = i + v[i..].iter().position(|&b| b == b'>').unwrap() + 1;
    v[j] = if v[j] == b'9' { b'1' } else { v[j] + 1 };
    DocumentoFirmado::nuevo(doc.nombre(), v).unwrap()
}

/// Evento RADIAN firmado sobre la factura `(numero_ref, cufe_ref)` de un
/// proveedor, emitido por [`NIT`] (adquirente) en `instante`.
pub fn evento(
    tipo: fe_domain::radian::TipoEvento,
    numero: &str,
    numero_ref: &str,
    cufe_ref: &str,
    instante: OffsetDateTime,
) -> DocumentoFirmado {
    use fe_domain::radian::{ConceptoReclamo, TipoEvento};
    use fe_ubl::evento::{DatosEvento, ParteEvento, PersonaEvento, ReferenciaEvento};
    let parte = |n: &str, nombre: &str| ParteEvento {
        razon_social: nombre.into(),
        identificacion: nit(n),
        tipo_organizacion: fe_domain::catalogos::TipoOrganizacion::PersonaJuridica,
    };
    let d = DatosEvento {
        tipo,
        concepto: (tipo == TipoEvento::Reclamo).then_some(ConceptoReclamo::DocumentoInconsistente),
        numero: numero.into(),
        emision: FechaHora::nueva(instante).unwrap(),
        emisor: parte(NIT, "EMPRESA DE PRUEBAS S.A.S."),
        receptor: parte("900108281", "Proveedor de Pruebas S.A.S."),
        referencia: ReferenciaEvento {
            numero: numero_ref.into(),
            cufe: fe_domain::Cufe::try_from(cufe_ref).unwrap(),
            tipo_documento: "01".into(),
        },
        persona: tipo.requiere_persona().then(|| PersonaEvento {
            identificacion: nit("900108281"),
            nombres: "Persona".into(),
            apellidos: "Pruebas".into(),
            cargo: None,
            area: None,
        }),
        notas: vec![],
        ambiente: Ambiente::Pruebas,
        software_id: SOFTWARE_ID.into(),
        proveedor: nit(NIT),
    };
    let pin = PinSoftware::nuevo(PIN.into()).unwrap();
    let x = fe_ubl::evento::generar_evento(&d, &pin).unwrap();
    let xml = x
        .firmar(
            pki().firmador(&pki().vigente).as_ref().unwrap(),
            &OpcionesFirma::en(instante),
        )
        .unwrap()
        .into_xml();
    DocumentoFirmado::nuevo(format!("ar{numero}.xml"), xml).unwrap()
}
