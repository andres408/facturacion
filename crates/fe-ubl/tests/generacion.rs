//! Generación UBL: muestra representativa, ida y vuelta, CUFE, escapes,
//! validaciones de contexto y ranura de la firma.
//!
//! Con `FE_UBL_XML_SALIDA=<dir>` escribe los XML de la muestra para el paso
//! `xsd` de `scripts/ci-local.sh`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod comun;

use comun::*;
use fe_domain::catalogos::*;
use fe_domain::{Cuerpo, Factura, NotaCredito, NotaDebito, Retencion};
use fe_ubl::leer::{Nodo, leer};
use fe_ubl::{
    ESQUEMA_CUDE, ESQUEMA_CUFE, ErrorUbl, ErrorVerificacion, RANURA_FIRMA, SecretoCufe,
    verificar_cufe,
};

fn texto(x: &fe_ubl::XmlGenerado) -> &str {
    std::str::from_utf8(x.xml()).unwrap()
}

fn secreto<'a>(
    m: &Muestra,
    c: &'a fe_crypto::ClaveTecnica,
    p: &'a fe_crypto::PinSoftware,
) -> SecretoCufe<'a> {
    if m.usa_clave() {
        SecretoCufe::ClaveTecnica(c)
    } else {
        SecretoCufe::Pin(p)
    }
}

#[test]
fn muestra_ida_y_vuelta() {
    let (c, p) = (clave(), pin());
    for (nombre, m) in muestras() {
        let x = m.generar().unwrap_or_else(|e| panic!("{nombre}: {e}"));
        escribir(nombre, &x);
        let s = texto(&x);
        let raiz = leer(s).unwrap_or_else(|e| panic!("{nombre}: {e}"));
        let dif = diferencias(&raiz, m.documento());
        assert!(dif.is_empty(), "{nombre}: {dif:#?}");

        // UUID = CUFE/CUDE recalculado desde el XML final.
        let cufe =
            verificar_cufe(s, secreto(&m, &c, &p)).unwrap_or_else(|e| panic!("{nombre}: {e}"));
        assert_eq!(&cufe, x.cufe(), "{nombre}");
        assert_eq!(
            raiz.texto_en(&["UUID"]),
            Some(x.cufe().as_str()),
            "{nombre}"
        );
        let esquema = if m.usa_clave() {
            ESQUEMA_CUFE
        } else {
            ESQUEMA_CUDE
        };
        assert_eq!(
            raiz.ruta(&["UUID"]).unwrap().atributo("schemeName"),
            Some(esquema)
        );

        // Con el secreto equivocado no coincide.
        let otro = if m.usa_clave() {
            SecretoCufe::Pin(&p)
        } else {
            SecretoCufe::ClaveTecnica(&c)
        };
        assert!(verificar_cufe(s, otro).is_err(), "{nombre}");

        // Encabezado.
        assert_eq!(raiz.texto_en(&["UBLVersionID"]), Some("UBL 2.1"));
        assert_eq!(raiz.texto_en(&["ProfileExecutionID"]), Some("2"));
        assert_eq!(raiz.texto_en(&["DocumentCurrencyCode"]), Some("COP"));
        assert_eq!(raiz.texto_en(&["IssueDate"]), Some("2026-12-18"));
        assert_eq!(raiz.texto_en(&["IssueTime"]), Some("10:30:15-05:00"));
        let mut con_moneda = 0;
        for n in raiz.descendientes() {
            if let Some(m) = n.atributo("currencyID") {
                assert_eq!(m, "COP", "{nombre}: {}", n.nombre);
                con_moneda += 1;
            }
        }
        assert!(con_moneda >= 10, "{nombre}: {con_moneda}");
        // Prefijo en CorporateRegistrationScheme del emisor solo en facturas.
        let crs = raiz.texto_en(&[
            "AccountingSupplierParty",
            "Party",
            "PartyLegalEntity",
            "CorporateRegistrationScheme",
            "ID",
        ]);
        assert_eq!(crs.is_some(), matches!(m, Muestra::Factura(..)), "{nombre}");

        // Extensiones: DianExtensions + ranura vacía para la firma.
        let ext: Vec<&Nodo> = raiz
            .ruta(&["UBLExtensions"])
            .unwrap()
            .todos("UBLExtension")
            .collect();
        assert_eq!(ext.len(), 2, "{nombre}");
        let dian = ext[0]
            .ruta(&["ExtensionContent", "DianExtensions"])
            .unwrap();
        assert_eq!(
            dian.ruta(&["InvoiceControl"]).is_some(),
            matches!(m, Muestra::Factura(..)),
            "{nombre}: InvoiceControl solo en facturas"
        );
        let qr = dian.texto_en(&["QRCode"]).unwrap();
        assert_eq!(
            qr,
            format!(
                "https://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey={}",
                x.cufe().as_str()
            )
        );
        let ssc = dian.texto_en(&["SoftwareSecurityCode"]).unwrap();
        let esperado =
            fe_crypto::software_security_code(SOFTWARE_ID, &p, &m.encabezado().numero).unwrap();
        assert_eq!(ssc, esperado);
        assert!(ext[1].ruta(&["ExtensionContent"]).unwrap().hijos.is_empty());
        assert_eq!(s.matches(RANURA_FIRMA).count(), 1, "{nombre}");
        let pos = x.posicion_firma().unwrap();
        assert_eq!(&s[pos..pos + 2], "</");
    }
}

#[test]
fn escapes_y_caracteres_especiales() {
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let s = texto(&x);
    assert!(s.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?><Invoice "));
    // Escapes canónicos (C14N): comillas literales en el texto.
    assert!(s.contains("Ñandú &amp; Hijos &lt;S.A.S.&gt; \"Cía\" 'Ltda'"));
    assert!(s.contains("Licencia &lt;anual&gt; &amp; soporte"));
    assert!(!s.contains("<anual>"));
    let raiz = leer(s).unwrap();
    assert_eq!(
        raiz.texto_en(&["AccountingSupplierParty", "Party", "PartyName", "Name"]),
        Some("Ñandú & Hijos <S.A.S.> \"Cía\" 'Ltda'")
    );
    assert_eq!(
        raiz.texto_en(&["Note"]),
        Some("Nota con <marcas> & \"comillas\" y tildes: áéíóú")
    );
}

#[test]
fn rechaza_caracteres_de_control() {
    let ctx = contexto();
    let mut enc = encabezado("SETP990000010", juridica());
    enc.notas = vec!["texto con \u{1} control".into()];
    let f = Factura::nueva(
        enc,
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![linea("x", "1", "10", vec![])],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    assert!(matches!(
        fe_ubl::generar_factura(&f, &ctx, &clave(), &pin()),
        Err(ErrorUbl::CaracterInvalido { .. })
    ));
}

fn factura_simple(numero: &str) -> Factura {
    Factura::nueva(
        encabezado(numero, juridica()),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![linea("x", "1", "10", vec![imp(Tributo::Iva, "19")])],
            ..Cuerpo::default()
        },
    )
    .unwrap()
}

#[test]
fn numeracion_y_vigencia() {
    let (c, p) = (clave(), pin());
    let ctx = contexto();
    let generar =
        |f: &Factura, ctx: &fe_ubl::ContextoEmision| fe_ubl::generar_factura(f, ctx, &c, &p);
    assert!(generar(&factura_simple("SETP990000000"), &ctx).is_ok());
    assert!(generar(&factura_simple("SETP995000000"), &ctx).is_ok());
    for malo in [
        "SETP989999999",
        "SETP995000001",
        "990000001",
        "SETP",
        "SETPX1",
        "OTRO990000001",
    ] {
        assert_eq!(
            generar(&factura_simple(malo), &ctx).unwrap_err(),
            ErrorUbl::FueraDeRango,
            "{malo}"
        );
    }
    let mut sin = ctx.clone();
    sin.numeracion = None;
    assert_eq!(
        generar(&factura_simple("SETP990000001"), &sin).unwrap_err(),
        ErrorUbl::NumeracionFaltante
    );
    let mut vencida = ctx.clone();
    if let Some(n) = vencida.numeracion.as_mut() {
        n.vigencia_hasta = time::macros::date!(2026 - 12 - 17);
    }
    assert_eq!(
        generar(&factura_simple("SETP990000001"), &vencida).unwrap_err(),
        ErrorUbl::FueraDeVigencia
    );
    let mut sin_prefijo = ctx.clone();
    if let Some(n) = sin_prefijo.numeracion.as_mut() {
        n.prefijo = None;
    }
    let x = generar(&factura_simple("990000001"), &sin_prefijo).unwrap();
    let raiz = leer(texto(&x)).unwrap();
    assert!(!raiz.descendientes().any(|n| n.nombre == "Prefix"));
    assert!(
        !raiz
            .descendientes()
            .any(|n| n.nombre == "CorporateRegistrationScheme")
    );
}

#[test]
fn moneda_y_emisor() {
    let ctx = contexto();
    let mut enc = encabezado("SETP990000001", juridica());
    enc.moneda = Moneda::try_from("USD").unwrap();
    let f = Factura::nueva(
        enc,
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![linea("x", "1", "10", vec![])],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    assert_eq!(
        fe_ubl::generar_factura(&f, &ctx, &clave(), &pin()).unwrap_err(),
        ErrorUbl::MonedaNoSoportada { moneda: "USD" }
    );
    let mut ctx2 = ctx.clone();
    ctx2.proveedor = natural().identificacion;
    assert!(
        fe_ubl::generar_factura(&factura_simple("SETP990000001"), &ctx2, &clave(), &pin()).is_err()
    );
    let mut ctx3 = ctx;
    ctx3.software_id = "con espacio".into();
    assert!(
        fe_ubl::generar_factura(&factura_simple("SETP990000001"), &ctx3, &clave(), &pin()).is_err()
    );
}

#[test]
fn notas_no_representables_y_periodo() {
    let p = pin();
    let ctx = contexto();
    let con_retencion = Cuerpo {
        lineas: vec![linea("x", "1", "1000", vec![imp(Tributo::Iva, "19")])],
        retenciones: vec![Retencion {
            tributo: Tributo::ReteRenta,
            porcentaje: d("2.5"),
            base: d("1000"),
        }],
        ..Cuerpo::default()
    };
    let nc = NotaCredito::nueva(
        encabezado("NC9", juridica()),
        TipoOperacionNotaCredito::ConReferencia,
        ConceptoNotaCredito::DevolucionParcial,
        Some(referencia()),
        con_retencion.clone(),
    )
    .unwrap();
    assert!(matches!(
        fe_ubl::generar_nota_credito(&nc, &ctx, &p),
        Err(ErrorUbl::NoRepresentable {
            tipo: "CreditNote",
            grupo: "WithholdingTaxTotal"
        })
    ));
    let nd = NotaDebito::nueva(
        encabezado("ND9", juridica()),
        TipoOperacionNotaDebito::ConReferencia,
        ConceptoNotaDebito::Intereses,
        Some(referencia()),
        con_retencion,
    )
    .unwrap();
    assert!(matches!(
        fe_ubl::generar_nota_debito(&nd, &ctx, &p),
        Err(ErrorUbl::NoRepresentable {
            tipo: "DebitNote",
            ..
        })
    ));
    let nc22 = NotaCredito::nueva(
        encabezado("NC10", juridica()),
        TipoOperacionNotaCredito::SinReferencia,
        ConceptoNotaCredito::Rebaja,
        None,
        Cuerpo {
            lineas: vec![linea("x", "1", "1000", vec![])],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    assert_eq!(
        fe_ubl::generar_nota_credito(&nc22, &ctx, &p).unwrap_err(),
        ErrorUbl::PeriodoFaltante {
            customization: "22"
        }
    );
    assert!(fe_ubl::generar_nota_credito(&nc22, &contexto_con_periodo(), &p).is_ok());
}

#[test]
fn estructura_de_notas() {
    for (nombre, m) in muestras() {
        let x = m.generar().unwrap();
        let raiz = leer(texto(&x)).unwrap();
        match &m {
            Muestra::Factura(f, _) => {
                assert_eq!(raiz.nombre, "Invoice");
                assert_eq!(
                    raiz.texto_en(&["InvoiceTypeCode"]),
                    Some(f.tipo().as_code())
                );
                assert!(raiz.ruta(&["DiscrepancyResponse"]).is_none());
            }
            Muestra::NotaCredito(n, _) => {
                assert_eq!(raiz.nombre, "CreditNote");
                assert_eq!(raiz.texto_en(&["CreditNoteTypeCode"]), Some("91"));
                assert_eq!(
                    raiz.texto_en(&["DiscrepancyResponse", "ResponseCode"]),
                    Some(n.concepto().as_code())
                );
                assert_eq!(
                    raiz.ruta(&["BillingReference"]).is_some(),
                    n.referencia().is_some(),
                    "{nombre}"
                );
                assert_eq!(
                    raiz.ruta(&["InvoicePeriod"]).is_some(),
                    n.referencia().is_none(),
                    "{nombre}"
                );
            }
            Muestra::NotaDebito(n, _) => {
                assert_eq!(raiz.nombre, "DebitNote");
                assert!(raiz.ruta(&["RequestedMonetaryTotal"]).is_some());
                assert!(raiz.ruta(&["LegalMonetaryTotal"]).is_none());
                assert_eq!(
                    raiz.texto_en(&["DiscrepancyResponse", "ResponseCode"]),
                    Some(n.concepto().as_code())
                );
                if let Some(r) = n.referencia() {
                    assert_eq!(
                        raiz.texto_en(&["BillingReference", "InvoiceDocumentReference", "UUID"]),
                        Some(r.cufe.as_str())
                    );
                }
            }
        }
    }
}

#[test]
fn verificar_detecta_alteraciones() {
    let (c, _) = (clave(), pin());
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let s = texto(&x);
    let total = leer(s)
        .unwrap()
        .texto_en(&["LegalMonetaryTotal", "PayableAmount"])
        .unwrap()
        .to_owned();
    let alterado = s.replace(
        &format!(">{total}</cbc:PayableAmount>"),
        ">1.00</cbc:PayableAmount>",
    );
    assert!(matches!(
        verificar_cufe(&alterado, SecretoCufe::ClaveTecnica(&c)),
        Err(ErrorVerificacion::NoCoincide { .. })
    ));
    let con_doctype = s.replacen(
        "<Invoice ",
        "<!DOCTYPE Invoice [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Invoice ",
        1,
    );
    assert!(matches!(
        verificar_cufe(&con_doctype, SecretoCufe::ClaveTecnica(&c)),
        Err(ErrorVerificacion::Lectura(_))
    ));
}

#[test]
fn debug_no_muestra_xml() {
    let (_, m) = muestras().into_iter().next().unwrap();
    let x = m.generar().unwrap();
    let dbg = format!("{x:?}");
    assert!(dbg.contains(x.cufe().as_str()));
    assert!(!dbg.contains("Invoice"));
    assert!(!dbg.contains("Adquirente"));
}

/// Notas sobre una factura de contingencia tipo 03: la referencia se
/// identifica con CUDE (§11.4.1 nota 2, pág. 663; CBG05 / DBG05).
#[test]
fn referencia_a_factura_de_contingencia_usa_cude() {
    let p = pin();
    let ctx = contexto();
    let cuerpo = || Cuerpo {
        lineas: vec![linea("x", "1", "1000", vec![imp(Tributo::Iva, "19")])],
        ..Cuerpo::default()
    };
    let ref03 = fe_domain::ReferenciaFactura {
        tipo: TipoFactura::Talonario,
        ..referencia()
    };
    let esquema = |xml: &[u8]| {
        let raiz = leer(std::str::from_utf8(xml).unwrap()).unwrap();
        raiz.ruta(&["BillingReference", "InvoiceDocumentReference", "UUID"])
            .unwrap()
            .atributo("schemeName")
            .map(str::to_owned)
    };
    for (r, esperado) in [(ref03, ESQUEMA_CUDE), (referencia(), ESQUEMA_CUFE)] {
        let nc = NotaCredito::nueva(
            encabezado("NC11", juridica()),
            TipoOperacionNotaCredito::ConReferencia,
            ConceptoNotaCredito::Anulacion,
            Some(r.clone()),
            cuerpo(),
        )
        .unwrap();
        let x = fe_ubl::generar_nota_credito(&nc, &ctx, &p).unwrap();
        assert_eq!(esquema(x.xml()).as_deref(), Some(esperado));
        let nd = NotaDebito::nueva(
            encabezado("ND11", juridica()),
            TipoOperacionNotaDebito::ConReferencia,
            ConceptoNotaDebito::Otros,
            Some(r),
            cuerpo(),
        )
        .unwrap();
        let x = fe_ubl::generar_nota_debito(&nd, &ctx, &p).unwrap();
        assert_eq!(esquema(x.xml()).as_deref(), Some(esperado));
        // El CUDE de la propia nota sigue siendo CUDE.
        assert!(
            verificar_cufe(std::str::from_utf8(x.xml()).unwrap(), SecretoCufe::Pin(&p)).is_ok()
        );
    }
}

/// `BaseAmount` sale de `fe-domain` (`bases_descuentos_cargos`), también
/// cuando el emisor la informa; `MultiplierFactorNumeric` con 2 decimales.
#[test]
fn bases_y_factor_de_descuentos() {
    let mut l = linea("x", "3", "10.005", vec![imp(Tributo::Iva, "19")]);
    l.descuentos_cargos.push(descuento("12.5"));
    l.descuentos_cargos.push(fe_domain::DescuentoCargo {
        valor: fe_domain::ValorDescuentoCargo::Fijo {
            valor: d("1"),
            base: Some(d("20")),
        },
        ..cargo_fijo("1")
    });
    let f = Factura::nueva(
        encabezado("SETP990000020", juridica()),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        Cuerpo {
            lineas: vec![l],
            ..Cuerpo::default()
        },
    )
    .unwrap();
    let x = fe_ubl::generar_factura(&f, &contexto(), &clave(), &pin()).unwrap();
    let raiz = leer(std::str::from_utf8(x.xml()).unwrap()).unwrap();
    let xl = raiz.ruta(&["InvoiceLine"]).unwrap();
    let acs: Vec<&Nodo> = xl.todos("AllowanceCharge").collect();
    let t = &f.documento().totales().lineas()[0];
    assert_eq!(t.bases_descuentos_cargos(), &[d("30.015"), d("20")]);
    assert_eq!(acs[0].texto_en(&["BaseAmount"]), Some("30.02"));
    assert_eq!(acs[0].texto_en(&["MultiplierFactorNumeric"]), Some("12.50"));
    assert_eq!(acs[1].texto_en(&["BaseAmount"]), Some("20.00"));
    assert_eq!(acs[1].texto_en(&["MultiplierFactorNumeric"]), Some("5.00"));
    for ac in raiz
        .descendientes()
        .filter(|n| n.nombre == "MultiplierFactorNumeric")
    {
        assert!(ac.texto.split('.').nth(1).is_some_and(|dec| dec.len() == 2));
    }
    // Más de 2 decimales en el porcentaje: lo rechaza fe-domain.
    let mut l = linea("x", "1", "100", vec![]);
    l.descuentos_cargos.push(descuento("12.345"));
    assert!(matches!(
        Factura::nueva(
            encabezado("SETP990000021", juridica()),
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            None,
            Cuerpo {
                lineas: vec![l],
                ..Cuerpo::default()
            },
        ),
        Err(fe_domain::ErrorDominio::PorcentajeDescuentoConDemasiadosDecimales { .. })
    ));
}

/// Transcripción tipo 03 (Fase 6B): `AdditionalDocumentReference` de la
/// factura de talonario (FAI01-FAI06, pág. 33-34 y 388-389) con su número,
/// CUDE y fecha; CUDE con el PIN y sin clave técnica (§11.4.1, pág.
/// 661-663). `generar_factura_contingencia` solo acepta el tipo 03 y la
/// factura normal no lleva la referencia.
#[test]
fn contingencia_03_referencia_la_factura_de_talonario() {
    let p = pin();
    let ctx = contexto();
    let cuerpo = || Cuerpo {
        lineas: vec![linea("x", "1", "235.28", vec![imp(Tributo::Iva, "19")])],
        ..Cuerpo::default()
    };
    let f03 = Factura::nueva(
        encabezado("SETP990000007", juridica()),
        TipoFactura::Talonario,
        TipoOperacionFactura::Estandar,
        None,
        cuerpo(),
    )
    .unwrap();
    let x = fe_ubl::generar_factura_contingencia(&f03, &ctx, &p).unwrap();
    let s = texto(&x);
    let raiz = leer(s).unwrap();
    assert_eq!(raiz.texto_en(&["InvoiceTypeCode"]), Some("03"));
    assert_eq!(
        raiz.ruta(&["UUID"]).and_then(|u| u.atributo("schemeName")),
        Some(ESQUEMA_CUDE)
    );
    let cude = verificar_cufe(s, SecretoCufe::Pin(&p)).unwrap();
    assert_eq!(&cude, x.cufe());
    let adr = raiz.ruta(&["AdditionalDocumentReference"]).unwrap();
    assert_eq!(adr.texto_en(&["ID"]), Some("SETP990000007"));
    assert_eq!(adr.texto_en(&["UUID"]), Some(cude.as_str()));
    assert_eq!(
        adr.ruta(&["UUID"]).and_then(|u| u.atributo("schemeName")),
        Some(ESQUEMA_CUDE)
    );
    assert_eq!(adr.texto_en(&["IssueDate"]), raiz.texto_en(&["IssueDate"]));
    assert_eq!(
        adr.texto_en(&["DocumentTypeCode"]),
        Some(fe_ubl::TIPO_DOCUMENTO_TALONARIO)
    );
    // Orden del esquema: después de los datos de cabecera y antes del emisor.
    let pos = |t: &str| s.find(t).unwrap();
    assert!(pos("<cac:AdditionalDocumentReference>") < pos("<cac:AccountingSupplierParty>"));
    assert!(pos("<cbc:LineCountNumeric>") < pos("<cac:AdditionalDocumentReference>"));

    // Transcripción corregida: número y CUDE propios; la referencia es la
    // factura de talonario original (FAI02-FAI05).
    let f03b = Factura::nueva(
        encabezado("SETP990000009", juridica()),
        TipoFactura::Talonario,
        TipoOperacionFactura::Estandar,
        None,
        cuerpo(),
    )
    .unwrap();
    let original = fe_ubl::TalonarioOriginal {
        numero: "SETP990000007".into(),
        cude: cude.clone(),
        fecha: time::macros::date!(2019 - 01 - 02),
    };
    let xb = fe_ubl::generar_transcripcion_corregida(&f03b, &ctx, &p, &original).unwrap();
    let raiz_b = leer(texto(&xb)).unwrap();
    assert_eq!(raiz_b.texto_en(&["ID"]), Some("SETP990000009"));
    let cude_b = verificar_cufe(texto(&xb), SecretoCufe::Pin(&p)).unwrap();
    assert_ne!(cude_b, cude);
    assert_eq!(raiz_b.texto_en(&["UUID"]), Some(cude_b.as_str()));
    let adr = raiz_b.ruta(&["AdditionalDocumentReference"]).unwrap();
    assert_eq!(adr.texto_en(&["ID"]), Some("SETP990000007"));
    assert_eq!(adr.texto_en(&["UUID"]), Some(cude.as_str()));
    assert_eq!(adr.texto_en(&["IssueDate"]), Some("2019-01-02"));
    assert_ne!(raiz_b.texto_en(&["IssueDate"]), Some("2019-01-02"));

    // Solo tipo 03.
    let f01 = Factura::nueva(
        encabezado("SETP990000008", juridica()),
        TipoFactura::Venta,
        TipoOperacionFactura::Estandar,
        None,
        cuerpo(),
    )
    .unwrap();
    assert!(matches!(
        fe_ubl::generar_factura_contingencia(&f01, &ctx, &p),
        Err(ErrorUbl::CampoInvalido {
            campo: "InvoiceTypeCode"
        })
    ));
    let x01 = fe_ubl::generar_factura(&f01, &ctx, &clave(), &p).unwrap();
    assert!(!texto(&x01).contains("AdditionalDocumentReference"));
}
