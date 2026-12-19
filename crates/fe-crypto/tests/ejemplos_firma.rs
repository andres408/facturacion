//! Regresión de `X509IssuerName` / `X509SerialNumber` contra los ejemplos
//! firmados de la caja de herramientas DIAN.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use base64::Engine as _;
use fe_crypto::Certificado;
use fe_crypto::c14n::Documento;
use fe_crypto::xades::NS_DS;

fn ejemplos() -> Vec<PathBuf> {
    let mut pila =
        vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/dian/caja/Ejemplificaciones")];
    let mut v = Vec::new();
    while let Some(d) = pila.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                pila.push(p);
            } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("xml")) {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

/// `(tipo, valor)` de un DN en el formato de `Certificado::emisor`
/// (RFC 4514: `,` sin espacios, `\,` escapado, tipos sin nombre corto como
/// `oid=#hexDER`).
fn rdns_rfc4514(dn: &str) -> Vec<(String, String)> {
    let mut partes = Vec::new();
    let mut actual = String::new();
    let mut escape = false;
    for c in dn.chars() {
        if escape {
            actual.push(c);
            escape = false;
        } else if c == '\\' {
            escape = true;
        } else if c == ',' {
            partes.push(std::mem::take(&mut actual));
        } else {
            actual.push(c);
        }
    }
    partes.push(actual);
    partes
        .into_iter()
        .map(|p| {
            let (t, v) = p.split_once('=').unwrap();
            let v = match v.strip_prefix('#') {
                // TLV DER de longitud corta: IA5String, UTF8String, PrintableString.
                Some(hex) => {
                    let b: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect();
                    assert!(b[1] < 0x80 && usize::from(b[1]) + 2 == b.len(), "{hex}");
                    String::from_utf8(b[2..].to_vec()).unwrap()
                }
                None => v.to_owned(),
            };
            (t.to_owned(), v)
        })
        .collect()
}

/// `(tipo, valor)` del formato de .NET (`X500DistinguishedName.Name`):
/// `, ` como separador, valores con comas entre comillas y nombres cortos
/// propios (`E`, `T`, `SERIALNUMBER`, `Description`, ...), que se llevan a
/// los de `Certificado::emisor`.
fn rdns_dotnet(dn: &str) -> Vec<(String, String)> {
    let mut partes = Vec::new();
    let mut actual = String::new();
    let mut comillas = false;
    let mut it = dn.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' => comillas = !comillas,
            ',' if !comillas && it.peek() == Some(&' ') => {
                it.next();
                partes.push(std::mem::take(&mut actual));
            }
            _ => actual.push(c),
        }
    }
    partes.push(actual);
    partes
        .into_iter()
        .map(|p| {
            let (t, v) = p.split_once('=').unwrap();
            let t = match t {
                "E" => "1.2.840.113549.1.9.1",
                "T" => "2.5.4.12",
                "SERIALNUMBER" => "2.5.4.5",
                "Description" => "2.5.4.13",
                "PostalCode" | "PostalCODE" => "2.5.4.17",
                otro => otro,
            };
            (t.to_owned(), v.to_owned())
        })
        .collect()
}

/// Para cada ejemplo firmado de la caja, `emisor()` y `serial()` del
/// `ds:X509Certificate` deben coincidir con `X509IssuerName` y
/// `X509SerialNumber` del primer `xades:Cert` (el del firmante).
///
/// Resultado sobre la caja 1.9 (38 ejemplos firmados): el serial coincide
/// en todos; el emisor coincide **byte a byte** en 29. Los otros 9 traen el
/// formato de .NET (`, `, `E=`, `T=`, `SERIALNUMBER=`, comillas), que no es
/// RFC 4514: se comparan normalizando ambos a `(tipo, valor)`. Ninguno queda
/// excluido.
#[test]
fn issuer_serial_coincide_con_los_ejemplos_de_la_dian() {
    let (mut exactos, mut normalizados) = (0, 0);
    for p in ejemplos() {
        let nombre = p.file_name().unwrap().to_string_lossy().into_owned();
        let datos = std::fs::read(&p).unwrap();
        let doc = Documento::leer(&datos).unwrap();
        let Some(&xc) = doc.buscar_todos(NS_DS, "X509Certificate").first() else {
            continue;
        };
        let b64: String = doc
            .texto(xc)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let c = Certificado::desde_der(&der).unwrap();
        let primero = |local: &str| {
            let i = *doc
                .buscar_todos(NS_DS, local)
                .first()
                .unwrap_or_else(|| panic!("{nombre}: {local}"));
            doc.texto(i).trim().to_owned()
        };
        assert_eq!(primero("X509SerialNumber"), c.serial(), "{nombre}");
        let declarado = primero("X509IssuerName");
        if declarado == c.emisor() {
            exactos += 1;
        } else {
            assert_eq!(
                rdns_dotnet(&declarado),
                rdns_rfc4514(c.emisor()),
                "{nombre}"
            );
            normalizados += 1;
        }
    }
    assert_eq!((exactos, normalizados), (29, 9));
}
