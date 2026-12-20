//! Representación gráfica de los XML de ejemplo de la DIAN (caja de
//! herramientas): determinismo, contenido mínimo y QR decodificable.
//!
//! Con `FE_PDF_SALIDA=<dir>` escribe para el paso `pdf` de
//! `scripts/ci-local.sh` (`scripts/verificar-pdf.sh`): `<dir>/<n>.pdf`, el
//! contenido esperado del QR en `<dir>/<n>.qr` y los textos que
//! `pdftotext` debe encontrar en `<dir>/<n>.esperado` (uno por línea).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use fe_pdf::datos::desde_xml;
use fe_pdf::pruebas::{leer_qr, textos};
use fe_pdf::{Opciones, representacion};

fn ejemplo(nombre: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/dian/caja/Ejemplificaciones/XMLs de ejemplo")
        .join(nombre);
    std::fs::read(p).unwrap()
}

fn escribir(nombre: &str, ext: &str, datos: &[u8]) {
    if let Some(d) = std::env::var_os("FE_PDF_SALIDA") {
        let d = PathBuf::from(d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("{nombre}.{ext}")), datos).unwrap();
    }
}

fn opciones() -> Opciones {
    Opciones {
        software: Some("fe-dian (software propio)".into()),
    }
}

#[test]
fn ejemplos_de_la_dian() {
    for (archivo, nombre, titulo) in [
        ("Generica.xml", "generica", "FACTURA ELECTRÓNICA DE VENTA"),
        ("CreditNote.xml", "nota-credito", "NOTA CRÉDITO ELECTRÓNICA"),
        ("DebitNote.xml", "nota-debito", "NOTA DÉBITO ELECTRÓNICA"),
        ("Servicios.xml", "servicios", "FACTURA ELECTRÓNICA DE VENTA"),
    ] {
        let xml = ejemplo(archivo);
        let d = desde_xml(&xml, None).unwrap();
        let pdf = representacion(&xml, None, &opciones()).unwrap();
        // Determinista.
        assert_eq!(
            pdf,
            representacion(&xml, None, &opciones()).unwrap(),
            "{nombre}"
        );
        assert!(pdf.starts_with(b"%PDF-1.4"));
        // Sin datos del host: la fecha de creación es la de emisión.
        let fecha: String = d.fecha.chars().filter(char::is_ascii_digit).collect();
        assert!(
            String::from_utf8_lossy(&pdf).contains(&format!("/CreationDate (D:{fecha}")),
            "{nombre}"
        );
        // El QR dibujado decodifica al contenido de §11.7 (pág. 673-675):
        // los campos del XML y, al final, la URL de sts:QRCode.
        let qr = leer_qr(&pdf).unwrap_or_default();
        assert_eq!(qr, d.qr, "{nombre}");
        assert!(qr.starts_with(&format!("NumFac: {}\n", d.numero)), "{qr}");
        assert!(
            qr.contains(&format!("{}: {}\n", d.etiqueta_cufe, d.cufe)),
            "{qr}"
        );
        assert!(qr.ends_with(&d.url_consulta), "{qr}");
        assert!(
            d.url_consulta.starts_with("https://catalogo-vpfe")
                && d.url_consulta.ends_with(&d.cufe),
            "{}",
            d.url_consulta
        );
        let t = textos(&pdf).join("\n");
        let mut esperado = vec![
            titulo.to_owned(),
            format!("No. {}", d.numero),
            d.cufe.clone(),
            d.emisor.razon_social.clone(),
            d.adquirente.razon_social.clone(),
            "TOTAL A PAGAR".to_owned(),
            "Proveedor del software (NIT)".to_owned(),
            "Página 1 de".to_owned(),
        ];
        if let Some(r) = &d.resolucion {
            esperado.push(format!("Resolución DIAN No. {}", r.numero));
        }
        for e in &esperado {
            assert!(t.contains(e.as_str()), "{nombre}: falta {e}");
        }
        escribir(nombre, "pdf", &pdf);
        escribir(nombre, "qr", d.qr.as_bytes());
        escribir(nombre, "esperado", esperado.join("\n").as_bytes());
    }
}

#[test]
fn muchas_lineas_paginan_con_qr_en_todas() {
    let xml = String::from_utf8(ejemplo("Generica.xml")).unwrap();
    // Repite la primera línea de la factura 120 veces.
    let i = xml.find("<cac:InvoiceLine>").unwrap();
    let j = xml.find("</cac:InvoiceLine>").unwrap() + "</cac:InvoiceLine>".len();
    let linea = &xml[i..j];
    let mut grande = String::from(&xml[..i]);
    for _ in 0..120 {
        grande.push_str(linea);
    }
    grande.push_str(&xml[j..]);
    let pdf = representacion(grande.as_bytes(), None, &Opciones::default()).unwrap();
    let s = String::from_utf8_lossy(&pdf);
    let paginas = s.matches("/Type /Page ").count();
    assert!(paginas >= 3, "{paginas}");
    // Un bloque de QR por página (anexo pág. 676).
    assert_eq!(s.matches("stream\n0 g\n").count(), paginas);
    let t = textos(&pdf).join("\n");
    let ultima = format!("Página {paginas} de {paginas}");
    assert!(t.contains(&ultima));
    let d = desde_xml(grande.as_bytes(), None).unwrap();
    escribir("muchas-lineas", "pdf", &pdf);
    escribir("muchas-lineas", "qr", d.qr.as_bytes());
    escribir("muchas-lineas", "esperado", ultima.as_bytes());
}

#[test]
fn rechaza_lo_que_no_es_factura() {
    assert!(representacion(b"<ApplicationResponse/>", None, &Opciones::default()).is_err());
    assert!(representacion(b"\xff\xfe", None, &Opciones::default()).is_err());
}
