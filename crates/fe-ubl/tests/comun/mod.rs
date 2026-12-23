//! Documentos de muestra y utilidades de las pruebas de `fe-ubl`.
//!
//! **Secretos:** la clave técnica y el PIN de estas pruebas son valores
//! ficticios (`CLAVE_PRUEBA`, `PIN_PRUEBA`), no reales.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::str::FromStr;

use fe_crypto::{ClaveTecnica, PinSoftware};
use fe_domain::catalogos::*;
use fe_domain::{
    Anticipo, ClaseDescuentoCargo, Cuerpo, Cufe, DescuentoCargo, Direccion, Documento, Encabezado,
    Factura, FechaHora, Identificacion, Impuesto, Linea, MedioPago, MuestraGratis, NotaCredito,
    NotaDebito, ReferenciaFactura, Retencion, Tarifa, Tercero, ValorDescuentoCargo, calcular_dv,
};
use fe_ubl::leer::Nodo;
use fe_ubl::{Ambiente, ContextoEmision, Numeracion, Periodo};
use rust_decimal::Decimal;
use time::macros::{date, datetime};

/// Clave técnica ficticia (no es una clave real).
pub const CLAVE_PRUEBA: &str = "clave-tecnica-ficticia-de-pruebas";
/// PIN ficticio (no es un PIN real).
pub const PIN_PRUEBA: &str = "00000";
/// SoftwareID ficticio.
pub const SOFTWARE_ID: &str = "00000000-0000-4000-8000-000000000000";

pub fn clave() -> ClaveTecnica {
    ClaveTecnica::nueva(CLAVE_PRUEBA.to_owned()).unwrap()
}

pub fn pin() -> PinSoftware {
    PinSoftware::nuevo(PIN_PRUEBA.to_owned()).unwrap()
}

pub fn d(s: &str) -> Decimal {
    Decimal::from_str(s).unwrap()
}

pub fn nit(numero: &str) -> Identificacion {
    Identificacion::nueva(
        TipoDocumentoIdentidad::Nit,
        numero,
        Some(calcular_dv(numero).unwrap()),
    )
    .unwrap()
}

pub fn bogota(linea: &str) -> Direccion {
    Direccion {
        pais: Pais::CO,
        departamento: Departamento::try_from("11").ok(),
        municipio: Municipio::try_from("11001").ok(),
        linea: linea.into(),
        codigo_postal: Some("110111".into()),
    }
}

pub fn emisor() -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit("900373076"),
        razon_social: "Ñandú & Hijos <S.A.S.> \"Cía\" 'Ltda'".into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![
            ResponsabilidadFiscal::GranContribuyente,
            ResponsabilidadFiscal::Autorretenedor,
        ],
        direccion: Some(bogota("Cra. 7 # 12-34 & Of. <201>")),
        correo: Some("facturacion@example.com".into()),
    }
}

pub fn juridica() -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit("900108281"),
        razon_social: "Adquirente Jurídica S.A.S.".into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![ResponsabilidadFiscal::AgenteRetencionIva],
        direccion: Some(Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("05").ok(),
            municipio: Municipio::try_from("05001").ok(),
            linea: "Calle 10 # 43-21".into(),
            codigo_postal: None,
        }),
        correo: Some("compras@example.com".into()),
    }
}

pub fn natural() -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaNatural,
        identificacion: Identificacion::nueva(
            TipoDocumentoIdentidad::CedulaCiudadania,
            "1020304050",
            None,
        )
        .unwrap(),
        razon_social: "José Pérez Ñúñez".into(),
        regimen: RegimenTributario::NoAplica,
        responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
        direccion: None,
        correo: None,
    }
}

pub fn contado() -> MedioPago {
    MedioPago {
        forma: FormaPago::Contado,
        medio: CodigoMedioPago::try_from("10").unwrap(),
        vencimiento: None,
    }
}

pub fn encabezado(numero: &str, adquirente: Tercero) -> Encabezado {
    Encabezado {
        numero: numero.into(),
        emision: FechaHora::nueva(datetime!(2026-12-18 10:30:15 -5)).unwrap(),
        moneda: Moneda::COP,
        emisor: emisor(),
        adquirente,
        medios_pago: vec![contado()],
        notas: vec!["Nota con <marcas> & \"comillas\" y tildes: áéíóú".into()],
    }
}

pub fn contexto() -> ContextoEmision {
    ContextoEmision {
        ambiente: Ambiente::Pruebas,
        software_id: SOFTWARE_ID.into(),
        proveedor: nit("900373076"),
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

pub fn contexto_con_periodo() -> ContextoEmision {
    ContextoEmision {
        periodo: Some(Periodo {
            inicio: date!(2026 - 11 - 01),
            fin: date!(2026 - 11 - 30),
        }),
        ..contexto()
    }
}

pub fn imp(t: Tributo, p: &str) -> Impuesto {
    Impuesto {
        tributo: t,
        tarifa: Tarifa::Porcentaje(d(p)),
        base_gravable: None,
    }
}

pub fn linea(desc: &str, cantidad: &str, precio: &str, impuestos: Vec<Impuesto>) -> Linea {
    Linea {
        descripcion: desc.into(),
        cantidad: d(cantidad),
        unidad: UnidadMedida::UNIDAD,
        precio_unitario: d(precio),
        descuentos_cargos: vec![],
        impuestos,
        muestra_gratis: None,
    }
}

pub fn descuento(pct: &str) -> DescuentoCargo {
    DescuentoCargo {
        clase: ClaseDescuentoCargo::Descuento,
        codigo: Some(CodigoDescuentoCargo::DescuentoNoCondicionado),
        motivo: Some("Descuento por volumen".into()),
        valor: ValorDescuentoCargo::Porcentaje {
            porcentaje: d(pct),
            base: None,
        },
    }
}

pub fn cargo_fijo(valor: &str) -> DescuentoCargo {
    DescuentoCargo {
        clase: ClaseDescuentoCargo::Cargo,
        codigo: Some(CodigoDescuentoCargo::RecargoNoCondicionado),
        motivo: None,
        valor: ValorDescuentoCargo::Fijo {
            valor: d(valor),
            base: None,
        },
    }
}

fn cuerpo(lineas: Vec<Linea>) -> Cuerpo {
    Cuerpo {
        lineas,
        ..Cuerpo::default()
    }
}

fn factura(numero: &str, adq: Tercero, c: Cuerpo) -> Factura {
    Factura::nueva(
        encabezado(numero, adq),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        c,
    )
    .unwrap()
}

pub fn referencia() -> ReferenciaFactura {
    ReferenciaFactura {
        numero: "SETP990000001".into(),
        cufe: Cufe::try_from("e988c01fe2901d1bbf37911758961f7083b6e5c58400552b309549d6fbaa6402c8ff67b51d3c6f4ed478dc94b0c8b0fc").unwrap(),
        fecha: date!(2026 - 12 - 17),
        tipo: TipoFactura::Venta,
    }
}

/// Un documento de la muestra con su contexto.
pub enum Muestra {
    Factura(Factura, ContextoEmision),
    NotaCredito(NotaCredito, ContextoEmision),
    NotaDebito(NotaDebito, ContextoEmision),
}

impl Muestra {
    pub fn documento(&self) -> &Documento {
        match self {
            Self::Factura(f, _) => f.documento(),
            Self::NotaCredito(n, _) => n.documento(),
            Self::NotaDebito(n, _) => n.documento(),
        }
    }

    pub fn encabezado(&self) -> &Encabezado {
        match self {
            Self::Factura(f, _) => f.encabezado(),
            Self::NotaCredito(n, _) => n.encabezado(),
            Self::NotaDebito(n, _) => n.encabezado(),
        }
    }

    /// `true` si el código es CUFE (clave técnica); `false` si es CUDE (PIN).
    pub fn usa_clave(&self) -> bool {
        matches!(self, Self::Factura(f, _) if f.tipo() != TipoFactura::Talonario)
    }

    pub fn generar(&self) -> Result<fe_ubl::XmlGenerado, fe_ubl::ErrorUbl> {
        match self {
            Self::Factura(f, c) => fe_ubl::generar_factura(f, c, &clave(), &pin()),
            Self::NotaCredito(n, c) => fe_ubl::generar_nota_credito(n, c, &pin()),
            Self::NotaDebito(n, c) => fe_ubl::generar_nota_debito(n, c, &pin()),
        }
    }
}

/// Muestra representativa para el XSD (criterio de salida de la Fase 2).
pub fn muestras() -> Vec<(&'static str, Muestra)> {
    let ctx = contexto();
    let mut v = Vec::new();

    // 1. Estándar con IVA 19 %, persona jurídica.
    v.push((
        "factura-iva-juridica",
        Muestra::Factura(
            factura(
                "SETP990000001",
                juridica(),
                cuerpo(vec![
                    linea(
                        "Servicio de consultoría",
                        "1",
                        "1500000",
                        vec![imp(Tributo::Iva, "19")],
                    ),
                    linea(
                        "Licencia <anual> & soporte",
                        "3",
                        "12600.06",
                        vec![imp(Tributo::Iva, "19")],
                    ),
                ]),
            ),
            ctx.clone(),
        ),
    ));

    // 2. Exenta (IVA 0 %) y excluida (sin impuestos), persona natural.
    v.push((
        "factura-exenta-excluida-natural",
        Muestra::Factura(
            factura(
                "SETP990000002",
                natural(),
                cuerpo(vec![
                    linea(
                        "Cuaderno (exento)",
                        "10",
                        "3500",
                        vec![imp(Tributo::Iva, "0")],
                    ),
                    linea("Libro (excluido)", "2", "45000", vec![]),
                ]),
            ),
            ctx.clone(),
        ),
    ));

    // 3. INC 8 % (restaurante) con ICA por mil e IVA en otra línea.
    v.push((
        "factura-inc-ica",
        Muestra::Factura(
            factura(
                "SETP990000003",
                juridica(),
                cuerpo(vec![
                    linea(
                        "Almuerzo ejecutivo",
                        "4",
                        "25000",
                        vec![imp(Tributo::Inc, "8")],
                    ),
                    linea(
                        "Servicio gravado con IVA e ICA",
                        "1",
                        "100000",
                        vec![imp(Tributo::Ica, "9.66"), imp(Tributo::Iva, "19")],
                    ),
                ]),
            ),
            ctx.clone(),
        ),
    ));

    // 4. Descuento y cargo globales, descuento de línea, retenciones,
    //    anticipo, venta a crédito con vencimiento.
    {
        let mut l1 = linea(
            "Equipo de cómputo",
            "2",
            "2500000",
            vec![imp(Tributo::Iva, "19")],
        );
        l1.descuentos_cargos.push(descuento("10"));
        let l2 = linea(
            "Instalación",
            "1",
            "300000.50",
            vec![imp(Tributo::Iva, "19")],
        );
        let c = Cuerpo {
            lineas: vec![l1, l2],
            descuentos_cargos: vec![descuento("5"), cargo_fijo("20000")],
            retenciones: vec![
                Retencion {
                    tributo: Tributo::ReteRenta,
                    porcentaje: d("2.5"),
                    base: d("4800000.50"),
                },
                Retencion {
                    tributo: Tributo::ReteIva,
                    porcentaje: d("15"),
                    base: d("912000.10"),
                },
            ],
            anticipos: vec![Anticipo {
                valor: d("500000"),
                fecha: Some(date!(2026 - 12 - 01)),
            }],
            redondeo: d("0.50"),
        };
        let mut enc = encabezado("SETP990000004", juridica());
        enc.medios_pago = vec![MedioPago {
            forma: FormaPago::Credito,
            medio: CodigoMedioPago::try_from("42").unwrap(),
            vencimiento: Some(date!(2027 - 01 - 17)),
        }];
        let f = Factura::nueva(
            enc,
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            Some(date!(2027 - 01 - 17)),
            c,
        )
        .unwrap();
        v.push((
            "factura-descuento-cargo-retenciones",
            Muestra::Factura(f, ctx.clone()),
        ));
    }

    // 5. Muestra gratis (IVA sobre el valor comercial) e INC bolsas nominal.
    {
        let mut gratis = linea(
            "Muestra gratis de producto",
            "1",
            "0",
            vec![imp(Tributo::Iva, "19")],
        );
        gratis.muestra_gratis = Some(MuestraGratis {
            tipo: TipoPrecioReferencia::ValorComercial,
            valor: d("50000"),
        });
        let bolsa = Linea {
            impuestos: vec![Impuesto {
                tributo: Tributo::IncBolsas,
                tarifa: Tarifa::Nominal {
                    valor_unitario: d("66"),
                },
                base_gravable: None,
            }],
            ..linea("Bolsa plástica", "3", "100", vec![])
        };
        let venta = linea(
            "Producto vendido",
            "1",
            "80000",
            vec![imp(Tributo::Iva, "19")],
        );
        v.push((
            "factura-muestra-gratis-bolsas",
            Muestra::Factura(
                factura(
                    "SETP990000005",
                    natural(),
                    cuerpo(vec![venta, gratis, bolsa]),
                ),
                ctx.clone(),
            ),
        ));
    }

    // 6. Factura de contingencia tipo 03 (CUDE con PIN).
    v.push((
        "factura-contingencia-03",
        Muestra::Factura(
            Factura::nueva(
                encabezado("SETP990000006", juridica()),
                TipoFactura::Talonario,
                TipoOperacionFactura::Estandar,
                None,
                cuerpo(vec![linea(
                    "Venta en contingencia",
                    "1",
                    "235.28",
                    vec![imp(Tributo::Iva, "19")],
                )]),
            )
            .unwrap(),
            ctx.clone(),
        ),
    ));

    // 7. Nota crédito con referencia (20).
    v.push((
        "nota-credito-20",
        Muestra::NotaCredito(
            NotaCredito::nueva(
                encabezado("NC1", juridica()),
                TipoOperacionNotaCredito::ConReferencia,
                ConceptoNotaCredito::DevolucionParcial,
                Some(referencia()),
                Cuerpo {
                    descuentos_cargos: vec![descuento("2")],
                    ..cuerpo(vec![linea(
                        "Devolución parcial",
                        "1",
                        "500000",
                        vec![imp(Tributo::Iva, "19")],
                    )])
                },
            )
            .unwrap(),
            contexto(),
        ),
    ));

    // 8. Nota crédito sin referencia (22), con periodo.
    v.push((
        "nota-credito-22",
        Muestra::NotaCredito(
            NotaCredito::nueva(
                encabezado("NC2", natural()),
                TipoOperacionNotaCredito::SinReferencia,
                ConceptoNotaCredito::DescuentoVolumen,
                None,
                cuerpo(vec![linea(
                    "Descuento por volumen de noviembre",
                    "1",
                    "80000",
                    vec![imp(Tributo::Iva, "19"), imp(Tributo::Inc, "8")],
                )]),
            )
            .unwrap(),
            contexto_con_periodo(),
        ),
    ));

    // 9. Nota débito con referencia (30).
    v.push((
        "nota-debito-30",
        Muestra::NotaDebito(
            NotaDebito::nueva(
                encabezado("ND1", juridica()),
                TipoOperacionNotaDebito::ConReferencia,
                ConceptoNotaDebito::Intereses,
                Some(referencia()),
                Cuerpo {
                    anticipos: vec![Anticipo {
                        valor: d("1000"),
                        fecha: None,
                    }],
                    descuentos_cargos: vec![cargo_fijo("1500")],
                    ..cuerpo(vec![linea(
                        "Intereses de mora",
                        "1",
                        "30000",
                        vec![imp(Tributo::Inc, "8")],
                    )])
                },
            )
            .unwrap(),
            contexto(),
        ),
    ));

    // 10. Nota débito sin referencia (32), con periodo.
    v.push((
        "nota-debito-32",
        Muestra::NotaDebito(
            NotaDebito::nueva(
                encabezado("ND2", natural()),
                TipoOperacionNotaDebito::SinReferencia,
                ConceptoNotaDebito::CambioValor,
                None,
                cuerpo(vec![linea(
                    "Ajuste de valor",
                    "2",
                    "12000",
                    vec![imp(Tributo::Iva, "19")],
                )]),
            )
            .unwrap(),
            contexto_con_periodo(),
        ),
    ));
    v
}

/// `ds:Signature` de relleno, estructuralmente válido según el XSD de
/// xmldsig, para validar con XSD lo que la Fase 3 entregará firmado. Los
/// valores son ceros: **no** es una firma.
pub const FIRMA_SIMULADA: &str = concat!(
    r#"<ds:Signature Id="firma-simulada"><ds:SignedInfo>"#,
    r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>"#,
    r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
    r#"<ds:Reference URI=""><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
    r#"<ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>"#,
    r#"<ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"#
);

/// Inserta [`FIRMA_SIMULADA`] en la ranura de la firma.
pub fn con_firma_simulada(x: &fe_ubl::XmlGenerado) -> Vec<u8> {
    let p = x.posicion_firma().expect("ranura de la firma");
    let mut v = x.xml().to_vec();
    v.splice(p..p, FIRMA_SIMULADA.bytes());
    v
}

/// Directorio de salida para el paso `xsd` de `scripts/ci-local.sh`
/// (`FE_UBL_XML_SALIDA`); `None` si no se pidió.
pub fn salida() -> Option<PathBuf> {
    std::env::var_os("FE_UBL_XML_SALIDA").map(PathBuf::from)
}

/// Escribe `nombre.xml` (tal cual) y `nombre.firma-simulada.xml`.
pub fn escribir(nombre: &str, x: &fe_ubl::XmlGenerado) {
    if let Some(dir) = salida() {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{nombre}.xml")), x.xml()).unwrap();
        std::fs::write(
            dir.join(format!("{nombre}.firma-simulada.xml")),
            con_firma_simulada(x),
        )
        .unwrap();
    }
}

/// Decimal de un nodo.
pub fn dec_en(n: &Nodo, ruta: &[&str]) -> Option<Decimal> {
    n.texto_en(ruta).map(d)
}

/// Compara los totales del XML leído con los del documento de origen.
/// Devuelve las diferencias (vacío = cuadra).
pub fn diferencias(raiz: &Nodo, doc: &Documento) -> Vec<String> {
    let mut dif = Vec::new();
    let t = doc.totales();
    let lmt = raiz
        .ruta(&["LegalMonetaryTotal"])
        .or_else(|| raiz.ruta(&["RequestedMonetaryTotal"]))
        .expect("total monetario");
    let cmp = |dif: &mut Vec<String>, campo: &str, xml: Option<Decimal>, origen: Decimal| {
        if xml != Some(origen) {
            dif.push(format!("{campo}: XML {xml:?}, origen {origen}"));
        }
    };
    cmp(
        &mut dif,
        "LineExtensionAmount",
        dec_en(lmt, &["LineExtensionAmount"]),
        t.valor_bruto(),
    );
    cmp(
        &mut dif,
        "TaxExclusiveAmount",
        dec_en(lmt, &["TaxExclusiveAmount"]),
        t.base_imponible(),
    );
    cmp(
        &mut dif,
        "TaxInclusiveAmount",
        dec_en(lmt, &["TaxInclusiveAmount"]),
        t.total_con_impuestos(),
    );
    cmp(
        &mut dif,
        "AllowanceTotalAmount",
        dec_en(lmt, &["AllowanceTotalAmount"]),
        t.total_descuentos(),
    );
    cmp(
        &mut dif,
        "ChargeTotalAmount",
        dec_en(lmt, &["ChargeTotalAmount"]),
        t.total_cargos(),
    );
    cmp(
        &mut dif,
        "PrepaidAmount",
        dec_en(lmt, &["PrepaidAmount"]),
        t.total_anticipos(),
    );
    cmp(
        &mut dif,
        "PayableRoundingAmount",
        Some(dec_en(lmt, &["PayableRoundingAmount"]).unwrap_or_default()),
        t.redondeo(),
    );
    cmp(
        &mut dif,
        "PayableAmount",
        dec_en(lmt, &["PayableAmount"]),
        t.total_a_pagar(),
    );
    let tts: Vec<&Nodo> = raiz.todos("TaxTotal").collect();
    if tts.len() != t.impuestos().len() {
        dif.push(format!(
            "TaxTotal: XML {}, origen {}",
            tts.len(),
            t.impuestos().len()
        ));
    }
    for (x, o) in tts.iter().zip(t.impuestos()) {
        cmp(
            &mut dif,
            &format!("TaxTotal {}", o.tributo()),
            dec_en(x, &["TaxAmount"]),
            o.valor(),
        );
        let subs: Vec<&Nodo> = x.todos("TaxSubtotal").collect();
        if subs.len() != o.subtotales().len() {
            dif.push(format!("TaxSubtotal {}: cantidad distinta", o.tributo()));
        }
        for (xs, os) in subs.iter().zip(o.subtotales()) {
            cmp(
                &mut dif,
                "TaxSubtotal/TaxAmount",
                dec_en(xs, &["TaxAmount"]),
                os.valor(),
            );
        }
    }
    let wts: Vec<&Nodo> = raiz.todos("WithholdingTaxTotal").collect();
    for (x, o) in wts.iter().zip(t.retenciones()) {
        cmp(
            &mut dif,
            &format!("WithholdingTaxTotal {}", o.tributo()),
            dec_en(x, &["TaxAmount"]),
            o.valor(),
        );
    }
    if wts.len() != t.retenciones().len() {
        dif.push("WithholdingTaxTotal: cantidad distinta".into());
    }
    let etiqueta = match raiz.nombre.as_str() {
        "Invoice" => "InvoiceLine",
        "CreditNote" => "CreditNoteLine",
        _ => "DebitNoteLine",
    };
    let lineas: Vec<&Nodo> = raiz.todos(etiqueta).collect();
    if lineas.len() != t.lineas().len()
        || raiz.texto_en(&["LineCountNumeric"]) != Some(&t.lineas().len().to_string())
    {
        dif.push("número de líneas".into());
    }
    for (i, ((xl, ol), entrada)) in lineas
        .iter()
        .zip(t.lineas())
        .zip(&doc.cuerpo().lineas)
        .enumerate()
    {
        cmp(
            &mut dif,
            &format!("línea {} valor", i + 1),
            dec_en(xl, &["LineExtensionAmount"]),
            ol.valor(),
        );
        let ltt: Vec<&Nodo> = xl.todos("TaxTotal").collect();
        if ltt.len() != ol.impuestos().len() {
            dif.push(format!("línea {}: número de TaxTotal", i + 1));
        }
        // Orden canónico: el i-ésimo TaxTotal es el i-ésimo impuesto.
        for (x, s) in ltt.iter().zip(ol.impuestos()) {
            let id = x.texto_en(&["TaxSubtotal", "TaxCategory", "TaxScheme", "ID"]);
            if id != Some(s.tributo().as_code()) {
                dif.push(format!("línea {}: orden de TaxTotal", i + 1));
            }
            cmp(
                &mut dif,
                &format!("línea {} {}", i + 1, s.tributo()),
                dec_en(x, &["TaxAmount"]),
                s.valor(),
            );
        }
        let precio = dec_en(xl, &["Price", "PriceAmount"]);
        if precio != Some(entrada.precio_unitario) {
            dif.push(format!("línea {}: PriceAmount", i + 1));
        }
        let bq = dec_en(xl, &["Price", "BaseQuantity"]);
        if bq != Some(entrada.cantidad) {
            dif.push(format!("línea {}: BaseQuantity != cantidad", i + 1));
        }
        if xl.texto_en(&["Item", "Description"]) != Some(entrada.descripcion.trim()) {
            dif.push(format!("línea {}: Description", i + 1));
        }
    }
    dif
}

/// Bytes desde el elemento raíz (sin la declaración XML).
pub fn sin_declaracion(xml: &[u8]) -> &[u8] {
    if xml.starts_with(b"<?xml") {
        let fin = xml
            .windows(2)
            .position(|w| w == b"?>")
            .expect("declaración")
            + 2;
        &xml[fin..]
    } else {
        xml
    }
}

// --- Eventos RADIAN ---------------------------------------------------------

use fe_domain::radian::{ConceptoReclamo, TipoEvento};
use fe_ubl::evento::{DatosEvento, ParteEvento, PersonaEvento, ReferenciaEvento};

pub const INSTANTE_EVENTO: time::OffsetDateTime = datetime!(2026-12-21 09:15:30 -5);
pub const CUFE_EVENTO: &str = "f2a09fc9a83fbc7b2a14e4adc89ef5917c96f375a3d102ce4e2d20d5cf64e1ca6ff8a618e3c14bb43a783a1595e8fc09";

pub fn parte_adquirente() -> ParteEvento {
    ParteEvento {
        razon_social: "Comprador & Cía <S.A.S.>".into(),
        identificacion: nit("900373979"),
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
    }
}

pub fn parte_proveedor() -> ParteEvento {
    ParteEvento {
        razon_social: "Proveedor de Pruebas S.A.S.".into(),
        identificacion: nit("900373972"),
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
    }
}

pub fn persona_evento() -> PersonaEvento {
    PersonaEvento {
        identificacion: Identificacion::nueva(
            TipoDocumentoIdentidad::CedulaCiudadania,
            "1098765432",
            None,
        )
        .unwrap(),
        nombres: "Persona".into(),
        apellidos: "De Pruebas".into(),
        cargo: Some("Almacenista".into()),
        area: Some("Bodega".into()),
    }
}

pub fn datos_evento(tipo: TipoEvento) -> DatosEvento {
    let (emisor, receptor) = if tipo == TipoEvento::AceptacionTacita {
        (parte_proveedor(), ParteEvento::dian())
    } else {
        (parte_adquirente(), parte_proveedor())
    };
    DatosEvento {
        tipo,
        concepto: (tipo == TipoEvento::Reclamo).then_some(ConceptoReclamo::MercanciaNoEntregada),
        numero: format!("EV{}", tipo.codigo()),
        emision: FechaHora::nueva(INSTANTE_EVENTO).unwrap(),
        emisor,
        receptor,
        referencia: ReferenciaEvento {
            numero: "SETP990000001".into(),
            cufe: Cufe::try_from(CUFE_EVENTO).unwrap(),
            tipo_documento: "01".into(),
        },
        persona: tipo.requiere_persona().then(persona_evento),
        notas: if tipo == TipoEvento::AceptacionTacita {
            vec![fe_ubl::evento::nota_tacita(
                "EV032",
                CUFE_EVENTO,
                "Comprador & Cía <S.A.S.>",
                "900373979",
            )]
        } else {
            vec![]
        },
        ambiente: Ambiente::Pruebas,
        software_id: SOFTWARE_ID.into(),
        proveedor: nit("900373076"),
    }
}
