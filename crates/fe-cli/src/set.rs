//! Generación del set de pruebas: facturas, notas crédito y notas débito
//! con datos variados (persona jurídica y natural; IVA 19 % y 5 %, IVA 0 %
//! exento, excluido sin IVA, INC 8 %; descuentos y cargos de línea y
//! globales; COP).
//!
//! Las notas referencian facturas **aceptadas** del mismo set con su CUFE
//! real ([`nota_credito`], [`nota_debito`] reciben la factura generada).
//! La firma se hace aparte ([`firmar`]), en `spawn_blocking`.

use std::str::FromStr as _;

use fe_crypto::xades::OpcionesFirma;
use fe_crypto::{ClaveTecnica, PinSoftware, Signer};
use fe_dian::{ClaseDocumento, DocumentoFirmado};
use fe_domain::catalogos::{
    CodigoDescuentoCargo, CodigoMedioPago, ConceptoNotaCredito, ConceptoNotaDebito, FormaPago,
    Moneda, RegimenTributario, ResponsabilidadFiscal, TipoDocumentoIdentidad, TipoFactura,
    TipoOperacionFactura, TipoOperacionNotaCredito, TipoOperacionNotaDebito, TipoOrganizacion,
    Tributo, UnidadMedida,
};
use fe_domain::{
    ClaseDescuentoCargo, Cuerpo, Cufe, DescuentoCargo, Documento, Encabezado, Factura, FechaHora,
    Identificacion, Impuesto, Linea, MedioPago, NotaCredito, NotaDebito, ReferenciaFactura, Tarifa,
    Tercero, ValorDescuentoCargo, calcular_dv,
};
use fe_ubl::{ContextoEmision, XmlGenerado};
use rust_decimal::Decimal;
use time::{OffsetDateTime, UtcOffset};

use crate::flujo::ErrorCli;

/// Datos de emisión (contexto, emisor, adquirentes y secretos del CUFE).
/// Sin `Debug`.
pub struct Emision {
    /// Contexto (ambiente 2, SoftwareID, proveedor y numeración).
    pub contexto: ContextoEmision,
    /// Emisor.
    pub emisor: Tercero,
    /// Adquirentes (se alternan jurídica y natural).
    pub adquirentes: Vec<Tercero>,
    /// Clave técnica del rango.
    pub clave: ClaveTecnica,
    /// PIN del software.
    pub pin: PinSoftware,
}

/// Documento generado (sin firmar).
pub struct Generado {
    /// Clase.
    pub clase: ClaseDocumento,
    /// Número (`ID`).
    pub numero: String,
    /// Descripción de la variante (datos usados).
    pub variante: &'static str,
    /// Documento del dominio con sus totales calculados.
    pub documento: Documento,
    /// Índice del adquirente.
    pub adquirente: usize,
    /// CUFE de la factura referenciada (notas).
    pub referencia: Option<String>,
    /// XML sin firmar.
    pub xml: XmlGenerado,
    /// Instante de emisión (= fecha de firma, regla FAD09e).
    pub emision: OffsetDateTime,
}

/// Documento firmado listo para enviar.
pub struct Firmado {
    /// Datos de generación.
    pub generado: Generado,
    /// Documento firmado y nombre de archivo del anexo.
    pub doc: DocumentoFirmado,
}

fn d(s: &str) -> Result<Decimal, ErrorCli> {
    Decimal::from_str(s).map_err(|_| ErrorCli::Generacion("decimal".into()))
}

fn g<E: std::fmt::Display>(e: E) -> ErrorCli {
    ErrorCli::Generacion(e.to_string())
}

/// Adquirentes ficticios por omisión: persona jurídica y persona natural.
///
/// # Errors
/// [`ErrorCli::Generacion`] (no ocurre con los datos fijos).
pub fn adquirentes_por_omision() -> Result<Vec<Tercero>, ErrorCli> {
    let nit = "900108281";
    Ok(vec![
        Tercero {
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
            identificacion: Identificacion::nueva(
                TipoDocumentoIdentidad::Nit,
                nit,
                Some(calcular_dv(nit).ok_or_else(|| g("dv"))?),
            )
            .map_err(g)?,
            razon_social: "ADQUIRENTE DE PRUEBAS S.A.S.".into(),
            regimen: RegimenTributario::Iva,
            responsabilidades: vec![ResponsabilidadFiscal::ImpuestoVentas],
            direccion: Some(fe_domain::Direccion {
                pais: fe_domain::catalogos::Pais::CO,
                departamento: fe_domain::catalogos::Departamento::try_from("05").ok(),
                municipio: fe_domain::catalogos::Municipio::try_from("05001").ok(),
                linea: "Carrera 43A # 1-50".into(),
                codigo_postal: None,
            }),
            correo: None,
        },
        Tercero {
            tipo_organizacion: TipoOrganizacion::PersonaNatural,
            identificacion: Identificacion::nueva(
                TipoDocumentoIdentidad::CedulaCiudadania,
                "1020304050",
                None,
            )
            .map_err(g)?,
            razon_social: "PERSONA NATURAL DE PRUEBAS".into(),
            regimen: RegimenTributario::NoAplica,
            responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
            direccion: None,
            correo: None,
        },
    ])
}

/// Ahora en Bogotá (`-05:00`), sin fracciones de segundo.
///
/// # Errors
/// [`ErrorCli::Generacion`] (no ocurre).
pub fn ahora() -> Result<OffsetDateTime, ErrorCli> {
    let bogota = UtcOffset::from_hms(-5, 0, 0).map_err(g)?;
    OffsetDateTime::now_utc()
        .to_offset(bogota)
        .replace_nanosecond(0)
        .map_err(g)
}

fn adquirente_para(e: &Emision, natural: bool) -> usize {
    let buscado = if natural {
        TipoOrganizacion::PersonaNatural
    } else {
        TipoOrganizacion::PersonaJuridica
    };
    e.adquirentes
        .iter()
        .position(|a| a.tipo_organizacion == buscado)
        .unwrap_or(0)
}

fn encabezado(
    e: &Emision,
    numero: &str,
    adquirente: usize,
    instante: OffsetDateTime,
) -> Result<Encabezado, ErrorCli> {
    Ok(Encabezado {
        numero: numero.into(),
        emision: FechaHora::nueva(instante).map_err(g)?,
        moneda: Moneda::COP,
        emisor: e.emisor.clone(),
        adquirente: e
            .adquirentes
            .get(adquirente)
            .cloned()
            .ok_or_else(|| g("sin adquirentes"))?,
        medios_pago: vec![MedioPago {
            forma: FormaPago::Contado,
            medio: CodigoMedioPago::try_from("10").map_err(g)?,
            vencimiento: None,
        }],
        notas: vec!["Documento del set de pruebas de habilitación".into()],
    })
}

fn impuesto(tributo: Tributo, tarifa: &str) -> Result<Impuesto, ErrorCli> {
    Ok(Impuesto {
        tributo,
        tarifa: Tarifa::Porcentaje(d(tarifa)?),
        base_gravable: None,
    })
}

fn linea(
    descripcion: &str,
    cantidad: &str,
    precio: &str,
    impuestos: Vec<Impuesto>,
) -> Result<Linea, ErrorCli> {
    Ok(Linea {
        descripcion: descripcion.into(),
        cantidad: d(cantidad)?,
        unidad: UnidadMedida::UNIDAD,
        precio_unitario: d(precio)?,
        descuentos_cargos: vec![],
        impuestos,
        muestra_gratis: None,
    })
}

fn descuento(pct: &str) -> Result<DescuentoCargo, ErrorCli> {
    Ok(DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: Some(CodigoDescuentoCargo::DescuentoNoCondicionado),
        motivo: Some("Descuento comercial".into()),
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d(pct)?,
            base: None,
        },
    })
}

fn cargo(valor: &str) -> Result<DescuentoCargo, ErrorCli> {
    Ok(DescuentoCargo {
        clase: ClaseDescuentoCargo::Cargo,
        codigo: Some(CodigoDescuentoCargo::RecargoNoCondicionado),
        motivo: Some("Cargo por transporte".into()),
        valor: ValorDescuentoCargo::Fijo {
            valor: d(valor)?,
            base: None,
        },
    })
}

/// Variantes de factura, en ciclo.
pub const VARIANTES_FACTURA: [&str; 6] = [
    "persona jurídica, IVA 19 %",
    "persona natural, IVA 19 % y 5 %, descuento de línea",
    "persona jurídica, excluida (sin IVA)",
    "persona natural, INC 8 %",
    "persona jurídica, IVA 19 %, descuento y cargo globales",
    "persona natural, exenta (IVA 0 %), cargo de línea",
];

fn cuerpo_factura(i: usize) -> Result<(Cuerpo, bool), ErrorCli> {
    let iva19 = || impuesto(Tributo::Iva, "19");
    Ok(match i % VARIANTES_FACTURA.len() {
        0 => (
            Cuerpo {
                lineas: vec![
                    linea("Servicio de consultoría", "2", "150000", vec![iva19()?])?,
                    linea("Licencia de software", "1", "89900.50", vec![iva19()?])?,
                ],
                ..Cuerpo::default()
            },
            false,
        ),
        1 => {
            let mut l = linea("Producto gravado", "3", "45000", vec![iva19()?])?;
            l.descuentos_cargos.push(descuento("10")?);
            (
                Cuerpo {
                    lineas: vec![
                        l,
                        linea(
                            "Producto tarifa diferencial",
                            "5",
                            "12000",
                            vec![impuesto(Tributo::Iva, "5")?],
                        )?,
                    ],
                    ..Cuerpo::default()
                },
                true,
            )
        }
        2 => (
            Cuerpo {
                lineas: vec![linea("Servicio excluido", "1", "250000", vec![])?],
                ..Cuerpo::default()
            },
            false,
        ),
        3 => (
            Cuerpo {
                lineas: vec![linea(
                    "Servicio de restaurante",
                    "4",
                    "35000",
                    vec![impuesto(Tributo::Inc, "8")?],
                )?],
                ..Cuerpo::default()
            },
            true,
        ),
        4 => (
            Cuerpo {
                lineas: vec![
                    linea("Equipo", "1", "1200000", vec![iva19()?])?,
                    linea("Accesorio", "2", "75000", vec![iva19()?])?,
                ],
                descuentos_cargos: vec![descuento("5")?, cargo("20000")?],
                ..Cuerpo::default()
            },
            false,
        ),
        _ => {
            let mut l = linea(
                "Producto exento",
                "10",
                "8000",
                vec![impuesto(Tributo::Iva, "0")?],
            )?;
            l.descuentos_cargos.push(cargo("5000")?);
            (
                Cuerpo {
                    lineas: vec![l],
                    ..Cuerpo::default()
                },
                true,
            )
        }
    })
}

/// Genera la factura `i` del set (número `numero`).
///
/// # Errors
/// [`ErrorCli::Generacion`].
pub fn factura(
    e: &Emision,
    i: usize,
    numero: &str,
    instante: OffsetDateTime,
) -> Result<Generado, ErrorCli> {
    let (cuerpo, natural) = cuerpo_factura(i)?;
    let adquirente = adquirente_para(e, natural);
    let f = Factura::nueva(
        encabezado(e, numero, adquirente, instante)?,
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        cuerpo,
    )
    .map_err(g)?;
    let xml = fe_ubl::generar_factura(&f, &e.contexto, &e.clave, &e.pin).map_err(g)?;
    Ok(Generado {
        clase: ClaseDocumento::Factura,
        numero: numero.into(),
        variante: VARIANTES_FACTURA
            .get(i % VARIANTES_FACTURA.len())
            .copied()
            .unwrap_or_default(),
        documento: f.documento().clone(),
        adquirente,
        referencia: None,
        xml,
        emision: instante,
    })
}

fn referencia(f: &Firmado) -> Result<ReferenciaFactura, ErrorCli> {
    Ok(ReferenciaFactura {
        numero: f.generado.numero.clone(),
        cufe: Cufe::try_from(f.doc.cufe()).map_err(g)?,
        fecha: f.generado.emision.date(),
        tipo: TipoFactura::Venta,
    })
}

/// Línea de la nota, con el impuesto de la primera línea de la factura.
fn linea_nota(f: &Firmado, descripcion: &str, precio: &str) -> Result<Linea, ErrorCli> {
    let impuestos = f
        .generado
        .documento
        .cuerpo()
        .lineas
        .first()
        .map(|l| l.impuestos.clone())
        .unwrap_or_default();
    linea(descripcion, "1", precio, impuestos)
}

/// Genera la nota crédito `i` que referencia la factura aceptada `f`.
///
/// # Errors
/// [`ErrorCli::Generacion`].
pub fn nota_credito(
    e: &Emision,
    i: usize,
    numero: &str,
    f: &Firmado,
    instante: OffsetDateTime,
) -> Result<Generado, ErrorCli> {
    let (concepto, variante) = if i.is_multiple_of(2) {
        (ConceptoNotaCredito::DevolucionParcial, "devolución parcial")
    } else {
        (ConceptoNotaCredito::Rebaja, "rebaja o descuento parcial")
    };
    let nota = NotaCredito::nueva(
        encabezado(e, numero, f.generado.adquirente, instante)?,
        TipoOperacionNotaCredito::ConReferencia,
        concepto,
        Some(referencia(f)?),
        Cuerpo {
            lineas: vec![linea_nota(f, "Devolución / rebaja", "10000")?],
            ..Cuerpo::default()
        },
    )
    .map_err(g)?;
    let xml = fe_ubl::generar_nota_credito(&nota, &e.contexto, &e.pin).map_err(g)?;
    Ok(Generado {
        clase: ClaseDocumento::NotaCredito,
        numero: numero.into(),
        variante,
        documento: nota.documento().clone(),
        adquirente: f.generado.adquirente,
        referencia: Some(f.doc.cufe().to_owned()),
        xml,
        emision: instante,
    })
}

/// Genera la nota débito `i` que referencia la factura aceptada `f`.
///
/// # Errors
/// [`ErrorCli::Generacion`].
pub fn nota_debito(
    e: &Emision,
    i: usize,
    numero: &str,
    f: &Firmado,
    instante: OffsetDateTime,
) -> Result<Generado, ErrorCli> {
    let (concepto, variante) = if i.is_multiple_of(2) {
        (ConceptoNotaDebito::Intereses, "intereses")
    } else {
        (ConceptoNotaDebito::GastosPorCobrar, "gastos por cobrar")
    };
    let nota = NotaDebito::nueva(
        encabezado(e, numero, f.generado.adquirente, instante)?,
        TipoOperacionNotaDebito::ConReferencia,
        concepto,
        Some(referencia(f)?),
        Cuerpo {
            lineas: vec![linea_nota(f, "Intereses / gastos", "5000")?],
            ..Cuerpo::default()
        },
    )
    .map_err(g)?;
    let xml = fe_ubl::generar_nota_debito(&nota, &e.contexto, &e.pin).map_err(g)?;
    Ok(Generado {
        clase: ClaseDocumento::NotaDebito,
        numero: numero.into(),
        variante,
        documento: nota.documento().clone(),
        adquirente: f.generado.adquirente,
        referencia: Some(f.doc.cufe().to_owned()),
        xml,
        emision: instante,
    })
}

/// Firma un documento (bloqueante: llamar desde `spawn_blocking`). La
/// fecha de firma es la de emisión.
///
/// # Errors
/// [`ErrorCli::Firma`] o [`ErrorCli::Generacion`].
pub fn firmar(
    generado: Generado,
    nombre_archivo: String,
    firmador: &dyn Signer,
) -> Result<Firmado, ErrorCli> {
    let xml = generado
        .xml
        .firmar(firmador, &OpcionesFirma::en(generado.emision))
        .map_err(|e| ErrorCli::Firma(e.to_string()))?
        .into_xml();
    let doc = DocumentoFirmado::nuevo(nombre_archivo, xml).map_err(g)?;
    Ok(Firmado { generado, doc })
}
