//! Lector XML mínimo sobre `quick-xml` (árbol en memoria, solo para leer).
//!
//! Seguridad:
//! - Rechaza `<!DOCTYPE>`: no hay DTD, ni entidades externas (XXE), ni
//!   bombas de expansión.
//! - Solo resuelve las 5 entidades predefinidas (`&amp;` ...) y las
//!   referencias numéricas (`&#65;`); cualquier otra entidad es un error.
//! - Limita el tamaño de la entrada, el número de elementos y el anidamiento
//!   ([`Limites`]; por defecto 10 MiB, 200 000 elementos y
//!   [`MAX_PROFUNDIDAD`]), para acotar la memoria ante entradas hostiles.
//!
//! Los nombres se guardan **sin prefijo** de espacio de nombres. El texto de
//! cada nodo se recorta (`trim`). Sirve para los XML propios y los de ejemplo
//! de la DIAN; no es un parser general.
//!
//! ```
//! let raiz = fe_ubl::leer::leer("<p:a xmlns:p='u' b='1 &amp; 2'><c>x &lt; y</c></p:a>")?;
//! assert_eq!(raiz.nombre, "a");
//! assert_eq!(raiz.atributo("b"), Some("1 & 2"));
//! assert_eq!(raiz.texto_en(&["c"]), Some("x < y"));
//! assert!(fe_ubl::leer::leer("<!DOCTYPE a><a/>").is_err());
//! # Ok::<(), fe_ubl::ErrorLectura>(())
//! ```

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::error::ErrorLectura;

/// Anidamiento máximo por defecto (los UBL de la DIAN no pasan de ~15).
pub const MAX_PROFUNDIDAD: usize = 64;
/// Tamaño máximo por defecto de la entrada: 10 MiB (una factura de 50 líneas
/// ocupa ~52 KB; el límite de la DIAN para el ZIP es menor).
pub const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Número máximo por defecto de elementos (~50 por línea de factura).
pub const MAX_NODOS: usize = 200_000;

/// Límites del lector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limites {
    /// Bytes de la entrada.
    pub max_bytes: usize,
    /// Elementos del documento.
    pub max_nodos: usize,
    /// Anidamiento.
    pub max_profundidad: usize,
}

impl Default for Limites {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES,
            max_nodos: MAX_NODOS,
            max_profundidad: MAX_PROFUNDIDAD,
        }
    }
}

/// Elemento XML.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Nodo {
    /// Nombre local (sin prefijo).
    pub nombre: String,
    /// Atributos (nombre local, valor ya normalizado).
    pub atributos: Vec<(String, String)>,
    /// Hijos en orden.
    pub hijos: Vec<Nodo>,
    /// Texto directo, sin espacios al inicio y al final.
    pub texto: String,
}

impl Nodo {
    /// Hijos directos con ese nombre.
    pub fn todos<'a>(&'a self, nombre: &'a str) -> impl Iterator<Item = &'a Nodo> + 'a {
        self.hijos.iter().filter(move |h| h.nombre == nombre)
    }

    /// Todos los descendientes (sin incluir `self`), en orden de documento.
    pub fn descendientes(&self) -> impl Iterator<Item = &Nodo> + '_ {
        let mut pila: Vec<&Nodo> = self.hijos.iter().rev().collect();
        std::iter::from_fn(move || {
            let n = pila.pop()?;
            pila.extend(n.hijos.iter().rev());
            Some(n)
        })
    }

    /// Primer descendiente que sigue la ruta de nombres (hijo a hijo).
    #[must_use]
    pub fn ruta(&self, ruta: &[&str]) -> Option<&Nodo> {
        let mut actual = self;
        for n in ruta {
            actual = actual.hijos.iter().find(|h| h.nombre == *n)?;
        }
        Some(actual)
    }

    /// Texto del descendiente en `ruta`.
    #[must_use]
    pub fn texto_en(&self, ruta: &[&str]) -> Option<&str> {
        self.ruta(ruta).map(|n| n.texto.as_str())
    }

    /// Valor de un atributo (nombre local).
    #[must_use]
    pub fn atributo(&self, nombre: &str) -> Option<&str> {
        self.atributos
            .iter()
            .find(|(k, _)| k == nombre)
            .map(|(_, v)| v.as_str())
    }
}

fn local(nombre: &str) -> String {
    nombre.rsplit(':').next().unwrap_or_default().to_owned()
}

fn mal(e: impl std::fmt::Display) -> ErrorLectura {
    ErrorLectura::MalFormado(e.to_string())
}

fn abrir(e: &BytesStart<'_>) -> Result<Nodo, ErrorLectura> {
    let mut nodo = Nodo {
        nombre: local(e.name().as_ref()),
        ..Nodo::default()
    };
    for a in e.attributes() {
        let a = a.map_err(mal)?;
        let valor = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| ErrorLectura::Entidad)?;
        nodo.atributos
            .push((local(a.key.as_ref()), valor.into_owned()));
    }
    Ok(nodo)
}

/// Lee un documento completo con los [`Limites`] por defecto.
///
/// # Errors
/// Los de [`leer_con`].
pub fn leer(xml: &str) -> Result<Nodo, ErrorLectura> {
    leer_con(xml, &Limites::default())
}

/// Lee un documento completo con límites propios.
///
/// # Errors
/// [`ErrorLectura::Tamano`], [`ErrorLectura::DemasiadosNodos`],
/// [`ErrorLectura::Profundidad`], [`ErrorLectura::Doctype`],
/// [`ErrorLectura::Entidad`], [`ErrorLectura::MalFormado`] o
/// [`ErrorLectura::SinRaiz`].
pub fn leer_con(xml: &str, limites: &Limites) -> Result<Nodo, ErrorLectura> {
    if xml.len() > limites.max_bytes {
        return Err(ErrorLectura::Tamano {
            maximo: limites.max_bytes,
        });
    }
    let mut nodos: usize = 0;
    let mut contar = || {
        nodos = nodos.saturating_add(1);
        if nodos > limites.max_nodos {
            Err(ErrorLectura::DemasiadosNodos {
                maximo: limites.max_nodos,
            })
        } else {
            Ok(())
        }
    };
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_end_names = true;
    let mut pila: Vec<Nodo> = vec![Nodo::default()];
    loop {
        match reader.read_event().map_err(mal)? {
            Event::DocType(_) => return Err(ErrorLectura::Doctype),
            Event::Start(e) => {
                contar()?;
                if pila.len() > limites.max_profundidad {
                    return Err(ErrorLectura::Profundidad);
                }
                pila.push(abrir(&e)?);
            }
            Event::Empty(e) => {
                contar()?;
                // Un elemento vacío también ocupa un nivel.
                if pila.len() > limites.max_profundidad {
                    return Err(ErrorLectura::Profundidad);
                }
                let nodo = abrir(&e)?;
                pila.last_mut()
                    .ok_or(ErrorLectura::SinRaiz)?
                    .hijos
                    .push(nodo);
            }
            Event::End(_) => {
                let mut nodo = pila.pop().ok_or_else(|| mal("cierre sin apertura"))?;
                nodo.texto = nodo.texto.trim().to_owned();
                pila.last_mut()
                    .ok_or_else(|| mal("cierre de más"))?
                    .hijos
                    .push(nodo);
            }
            Event::Text(t) => {
                if let Some(n) = pila.last_mut() {
                    n.texto.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(n) = pila.last_mut() {
                    n.texto.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let texto = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(mal)?
                        .ok_or_else(|| mal("referencia numérica inválida"))?
                        .to_string()
                } else {
                    let nombre = r.xml10_content();
                    match nombre.as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => return Err(ErrorLectura::Entidad),
                    }
                    .to_owned()
                };
                if let Some(n) = pila.last_mut() {
                    n.texto.push_str(&texto);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let mut raiz = pila.pop().ok_or(ErrorLectura::SinRaiz)?;
    if !pila.is_empty() {
        return Err(mal("elementos sin cerrar"));
    }
    if raiz.hijos.len() > 1 {
        return Err(mal("más de un elemento raíz"));
    }
    raiz.hijos.pop().ok_or(ErrorLectura::SinRaiz)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn limites_de_bytes_y_nodos() {
        let l = Limites {
            max_bytes: 20,
            max_nodos: 3,
            max_profundidad: 2,
        };
        assert!(leer_con("<a><b/><c></c></a>", &l).is_ok());
        assert!(leer_con("<a><b></b></a>", &l).is_ok());
        assert_eq!(
            leer_con("<a><b/><c/><d/></a>", &l),
            Err(ErrorLectura::DemasiadosNodos { maximo: 3 })
        );
        assert_eq!(
            leer_con("<a>texto de más de veinte bytes</a>", &l),
            Err(ErrorLectura::Tamano { maximo: 20 })
        );
        assert_eq!(
            leer_con("<a><b><c/></b></a>", &l),
            Err(ErrorLectura::Profundidad)
        );
        assert_eq!(Limites::default().max_bytes, 10 * 1024 * 1024);
        assert_eq!(Limites::default().max_nodos, 200_000);
        // Por defecto: muchos elementos pequeños se cortan por número.
        let muchos = format!("<a>{}</a>", "<b/>".repeat(MAX_NODOS));
        assert!(muchos.len() < MAX_BYTES);
        assert_eq!(
            leer(&muchos),
            Err(ErrorLectura::DemasiadosNodos { maximo: MAX_NODOS })
        );
        let grande = format!("<a>{}</a>", "x".repeat(MAX_BYTES));
        assert_eq!(
            leer(&grande),
            Err(ErrorLectura::Tamano { maximo: MAX_BYTES })
        );
    }

    #[test]
    fn rechaza_doctype_y_entidades() {
        let xxe = r#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#;
        assert_eq!(leer(xxe), Err(ErrorLectura::Doctype));
        let bomba = r#"<!DOCTYPE a [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><a>&b;</a>"#;
        assert_eq!(leer(bomba), Err(ErrorLectura::Doctype));
        assert_eq!(leer("<a>&x;</a>"), Err(ErrorLectura::Entidad));
        assert_eq!(leer("<a b='&x;'/>"), Err(ErrorLectura::Entidad));
        assert_eq!(leer("<a>&nbsp;</a>"), Err(ErrorLectura::Entidad));
    }

    #[test]
    fn predefinidas_y_numericas() {
        let ok =
            leer("<p:a xmlns:p=\"u\" b='1 &amp; 2'>x &lt; y &#65;&#x42; &quot;&apos;&gt;</p:a>")
                .unwrap();
        assert_eq!(ok.nombre, "a");
        assert_eq!(ok.atributo("b"), Some("1 & 2"));
        assert_eq!(ok.texto, "x < y AB \"'>");
    }

    #[test]
    fn mal_formados() {
        for x in ["", "<a>", "<a></b>", "<a/><b/>", "texto", "<a><b></a>"] {
            assert!(leer(x).is_err(), "{x:?}");
        }
    }

    #[test]
    fn limita_profundidad() {
        let n = MAX_PROFUNDIDAD + 2;
        let x = format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert_eq!(leer(&x), Err(ErrorLectura::Profundidad));
        let n = MAX_PROFUNDIDAD;
        let x = format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert!(leer(&x).is_ok());
    }

    #[test]
    fn cdata_y_rutas() {
        let r = leer("<a><b><c><![CDATA[<x>&]]></c></b><b><c>2</c></b></a>").unwrap();
        assert_eq!(r.texto_en(&["b", "c"]), Some("<x>&"));
        assert_eq!(r.todos("b").count(), 2);
        assert_eq!(r.texto_en(&["z"]), None);
    }
}
