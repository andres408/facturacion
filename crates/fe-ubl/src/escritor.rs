//! Escritor XML en streaming sobre `quick_xml::Writer<Vec<u8>>`.
//!
//! Sin DOM: cada elemento se escribe una sola vez, en orden. `quick-xml`
//! escapa `& < > " '` y `\r` en el texto, y además `\t` y `\n` en los
//! atributos. Antes de escribir se rechazan los caracteres que XML 1.0 no
//! admite ni escapados ([`ErrorUbl::CaracterInvalido`]).

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use rust_decimal::Decimal;

use crate::error::ErrorUbl;

pub(crate) type R = Result<(), ErrorUbl>;

/// `Char` de XML 1.0 (§2.2).
const fn valido_xml(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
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

    pub(crate) fn abrir(&mut self, n: &'static str, attrs: &[(&str, &str)]) -> R {
        let mut e = BytesStart::new(n);
        for (k, v) in attrs {
            validar_texto(n, v)?;
            e.push_attribute((*k, *v));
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
            .write_event(Event::Text(BytesText::new(texto)))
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
        e.hoja_con("a", &[("b", "x\"<&\n")], "1 < 2 & \"3\" 'ñ' \r")
            .unwrap();
        let s = String::from_utf8(e.en_bytes()).unwrap();
        assert_eq!(
            s,
            "<a b=\"x&quot;&lt;&amp;&#10;\">1 &lt; 2 &amp; &quot;3&quot; &apos;ñ&apos; &#13;</a>"
        );
        let mut e = Escritor::nuevo(8);
        assert_eq!(
            e.hoja("a", "  "),
            Err(ErrorUbl::CampoInvalido { campo: "a" })
        );
    }
}
