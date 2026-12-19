//! Árbol XML mínimo sobre `quick-xml` para leer los XML de ejemplo de la DIAN.
//!
//! Seguridad: rechaza `<!DOCTYPE>` (no hay DTD ni entidades externas, XXE) y
//! solo resuelve las 5 entidades predefinidas y las referencias numéricas.
//! Los nombres se guardan sin prefijo de espacio de nombres.

use quick_xml::events::Event;
use quick_xml::{Reader, XmlVersion};

/// Elemento XML.
#[derive(Debug, Default)]
pub struct Nodo {
    /// Nombre local (sin prefijo).
    pub nombre: String,
    /// Atributos (nombre local, valor).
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

    /// Primer descendiente que sigue la ruta de nombres.
    pub fn ruta(&self, ruta: &[&str]) -> Option<&Nodo> {
        let mut actual = self;
        for n in ruta {
            actual = actual.hijos.iter().find(|h| h.nombre == *n)?;
        }
        Some(actual)
    }

    /// Texto del descendiente en `ruta`.
    pub fn texto_en(&self, ruta: &[&str]) -> Option<&str> {
        self.ruta(ruta).map(|n| n.texto.as_str())
    }

    /// Valor de un atributo.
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

fn abrir(e: &quick_xml::events::BytesStart<'_>) -> Result<Nodo, String> {
    let mut nodo = Nodo {
        nombre: local(e.name().as_ref()),
        ..Nodo::default()
    };
    for a in e.attributes() {
        let a = a.map_err(|e| e.to_string())?;
        let valor = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| e.to_string())?;
        nodo.atributos
            .push((local(a.key.as_ref()), valor.into_owned()));
    }
    Ok(nodo)
}

/// Lee un documento completo. Falla con DOCTYPE o entidades no predefinidas.
pub fn leer(xml: &str) -> Result<Nodo, String> {
    let mut reader = Reader::from_str(xml);
    let mut pila: Vec<Nodo> = vec![Nodo::default()];
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::DocType(_) => return Err("DOCTYPE no permitido".into()),
            Event::Start(e) => pila.push(abrir(&e)?),
            Event::Empty(e) => {
                let nodo = abrir(&e)?;
                pila.last_mut().ok_or("pila vacía")?.hijos.push(nodo);
            }
            Event::End(_) => {
                let mut nodo = pila.pop().ok_or("cierre sin apertura")?;
                nodo.texto = nodo.texto.trim().to_owned();
                pila.last_mut().ok_or("cierre de más")?.hijos.push(nodo);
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
                        .map_err(|e| e.to_string())?
                        .ok_or("referencia numérica inválida")?
                        .to_string()
                } else {
                    let nombre = r.xml10_content();
                    quick_xml::escape::unescape(&format!("&{nombre};"))
                        .map_err(|_| format!("entidad no permitida: {nombre}"))?
                        .into_owned()
                };
                if let Some(n) = pila.last_mut() {
                    n.texto.push_str(&texto);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let mut raiz = pila.pop().ok_or("documento vacío")?;
    if !pila.is_empty() {
        return Err("elementos sin cerrar".into());
    }
    raiz.hijos.pop().ok_or_else(|| "sin elemento raíz".into())
}

#[test]
fn rechaza_doctype_y_entidades_externas() {
    let xxe =
        r#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#;
    assert!(leer(xxe).is_err());
    assert!(leer("<a>&x;</a>").is_err());
    let ok = leer("<p:a xmlns:p=\"u\" b='1 &amp; 2'>x &lt; y &#65;</p:a>").unwrap();
    assert_eq!(ok.nombre, "a");
    assert_eq!(ok.atributo("b"), Some("1 & 2"));
    assert_eq!(ok.texto, "x < y A");
}
