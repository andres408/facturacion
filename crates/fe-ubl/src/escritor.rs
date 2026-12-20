//! Escritor XML en streaming sobre `quick_xml::Writer<Vec<u8>>`.
//!
//! Sin DOM: cada elemento se escribe una sola vez, en orden. Antes de
//! escribir se rechazan los caracteres que XML 1.0 no admite ni escapados
//! ([`ErrorUbl::CaracterInvalido`]).
//!
//! # Forma canónica (C14N 1.0)
//!
//! La salida, sin la declaración XML, ya es su propia forma canónica
//! (<http://www.w3.org/TR/2001/REC-xml-c14n-20010315>), para que la firma
//! (Fase 3) calcule el digest del documento sobre los bytes tal cual y nunca
//! haya que volver a serializar:
//! - escapes canónicos ([`fe_crypto::c14n`]): en el texto solo `&amp;`,
//!   `&lt;`, `&gt;` y `&#xD;`; en los atributos `&amp;`, `&lt;`, `&quot;`,
//!   `&#x9;`, `&#xA;` y `&#xD;` (las comillas simples y `>` van literales);
//! - atributos entre comillas dobles: primero las declaraciones de espacio
//!   de nombres ordenadas por prefijo (`xmlns` primero) y luego los demás
//!   ordenados por nombre (todos sin prefijo, es decir sin espacio de
//!   nombres, así que el orden por nombre local es el de C14N);
//! - elementos vacíos como `<a></a>`, sin espacios entre elementos.
//!
//! Las pruebas comparan `C14N(xml) == xml` sobre toda la muestra y con
//! textos aleatorios (`proptest`).

use std::borrow::Cow;

use quick_xml::Writer;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::name::QName;
use rust_decimal::Decimal;

use crate::error::ErrorUbl;

pub(crate) type R = Result<(), ErrorUbl>;

/// `Char` de XML 1.0 (§2.2).
const fn valido_xml(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn es_declaracion(k: &str) -> bool {
    k == "xmlns" || k.starts_with("xmlns:")
}

pub(crate) fn validar_texto(elemento: &'static str, t: &str) -> R {
    if t.chars().all(valido_xml) {
        Ok(())
    } else {
        Err(ErrorUbl::CaracterInvalido { elemento })
    }
}

/// Decimal con al menos 2 decimales y sin ceros sobrantes más allá
/// (`19` → `19.00`, `0.414` → `0.414`, `1.500000` → `1.50`). Para cantidades,
/// precios unitarios, tarifas y valores por unidad, que el anexo admite con
/// hasta 6 decimales (`p (0-6)`): **no** redondea.
pub(crate) fn decimal_min2(v: Decimal) -> String {
    let mut x = v.normalize();
    if x.scale() < 2 {
        x.rescale(2);
    }
    x.to_string()
}

pub(crate) struct Escritor {
    w: Writer<Vec<u8>>,
}

fn io(_: std::io::Error) -> ErrorUbl {
    ErrorUbl::Escritura
}

impl Escritor {
    pub(crate) fn nuevo(capacidad: usize) -> Self {
        Self {
            w: Writer::new(Vec::with_capacity(capacidad)),
        }
    }

    pub(crate) fn declaracion(&mut self) -> R {
        self.w
            .write_event(Event::Decl(BytesDecl::new(
                "1.0",
                Some("UTF-8"),
                Some("no"),
            )))
            .map_err(io)
    }

    /// Etiqueta de apertura con los atributos en el orden canónico.
    pub(crate) fn abrir(&mut self, n: &'static str, attrs: &[(&str, &str)]) -> R {
        let mut e = BytesStart::new(n);
        let mut orden: Vec<&(&str, &str)> = attrs.iter().collect();
        // Declaraciones de espacio de nombres primero (por prefijo), luego
        // los atributos por nombre. Ningún atributo del generador lleva
        // prefijo (no tienen espacio de nombres).
        orden.sort_by_key(|(k, _)| (!es_declaracion(k), *k));
        debug_assert!(
            orden
                .iter()
                .all(|(k, _)| es_declaracion(k) || !k.contains(':'))
        );
        for (k, v) in orden {
            validar_texto(n, v)?;
            e.push_attribute(Attribute {
                key: QName(k),
                value: Cow::Owned(fe_crypto::c14n::atributo_canonico(v)),
            });
        }
        self.w.write_event(Event::Start(e)).map_err(io)
    }

    pub(crate) fn cerrar(&mut self, n: &'static str) -> R {
        self.w.write_event(Event::End(BytesEnd::new(n))).map_err(io)
    }

    /// `<n attrs>texto</n>`; el texto no puede ser vacío.
    pub(crate) fn hoja_con(&mut self, n: &'static str, attrs: &[(&str, &str)], texto: &str) -> R {
        if texto.trim().is_empty() {
            return Err(ErrorUbl::CampoInvalido { campo: n });
        }
        validar_texto(n, texto)?;
        self.abrir(n, attrs)?;
        self.w
            .write_event(Event::Text(BytesText::from_escaped(
                fe_crypto::c14n::texto_canonico(texto),
            )))
            .map_err(io)?;
        self.cerrar(n)
    }

    pub(crate) fn hoja(&mut self, n: &'static str, texto: &str) -> R {
        self.hoja_con(n, &[], texto)
    }

    /// Monto con `currencyID` y 2 decimales half-even ([`fe_domain::formato_monto`]).
    pub(crate) fn monto(&mut self, n: &'static str, v: Decimal, moneda: &str) -> R {
        self.hoja_con(n, &[("currencyID", moneda)], &fe_domain::formato_monto(v))
    }

    /// `<n></n>` sin contenido (ranura de la firma).
    pub(crate) fn vacio(&mut self, n: &'static str) -> R {
        self.abrir(n, &[])?;
        self.cerrar(n)
    }

    /// Evento crudo (CDATA del `AttachedDocument`).
    pub(crate) fn evento(&mut self, ev: Event<'_>) -> R {
        self.w.write_event(ev).map_err(io)
    }

    pub(crate) fn en_bytes(self) -> Vec<u8> {
        self.w.into_inner()
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn caracteres_xml() {
        assert!(validar_texto("x", "Ñandú & <Cía> \"S.A.S\" 'ok' \t\n\r 😀").is_ok());
        for malo in ["\u{0}", "a\u{1}b", "\u{1f}", "\u{fffe}", "\u{ffff}"] {
            assert_eq!(
                validar_texto("x", malo),
                Err(ErrorUbl::CaracterInvalido { elemento: "x" })
            );
        }
    }

    #[test]
    fn decimales_minimo_dos() {
        let d = |s| Decimal::from_str(s).unwrap();
        assert_eq!(decimal_min2(d("19")), "19.00");
        assert_eq!(decimal_min2(d("1.000000")), "1.00");
        assert_eq!(decimal_min2(d("0.414")), "0.414");
        assert_eq!(decimal_min2(d("1260.006")), "1260.006");
        assert_eq!(decimal_min2(d("0")), "0.00");
    }

    #[test]
    fn escapa_texto_y_atributos() {
        let mut e = Escritor::nuevo(64);
        e.hoja_con(
            "a",
            &[
                ("z", "1"),
                ("b", "x\"<&>'\n\t\r"),
                ("xmlns:p", "u"),
                ("xmlns", "d"),
            ],
            "1 < 2 & \"3\" 'ñ' > \r\n\t",
        )
        .unwrap();
        let s = String::from_utf8(e.en_bytes()).unwrap();
        assert_eq!(
            s,
            "<a xmlns=\"d\" xmlns:p=\"u\" b=\"x&quot;&lt;&amp;>'&#xA;&#x9;&#xD;\" z=\"1\">1 &lt; 2 &amp; \"3\" 'ñ' &gt; &#xD;\n\t</a>"
        );
        // Ya es su forma canónica.
        assert_eq!(fe_crypto::c14n::c14n(s.as_bytes()).unwrap(), s.as_bytes());
        let mut e = Escritor::nuevo(8);
        assert_eq!(
            e.hoja("a", "  "),
            Err(ErrorUbl::CampoInvalido { campo: "a" })
        );
    }
}
