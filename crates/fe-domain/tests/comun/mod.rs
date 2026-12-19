//! Lector XML de las pruebas: el de `fe_ubl::leer` (sin DTD ni entidades
//! externas, XXE). Antes vivía aquí; se movió a `fe-ubl` en la Fase 2.

pub use fe_ubl::leer::Nodo;

/// Lee un documento completo. Falla con DOCTYPE o entidades no predefinidas.
pub fn leer(xml: &str) -> Result<Nodo, String> {
    fe_ubl::leer::leer(xml).map_err(|e| e.to_string())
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
