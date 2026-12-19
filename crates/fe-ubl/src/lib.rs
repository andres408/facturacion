//! `fe-ubl`: Generacion y lectura de UBL 2.1 en streaming con quick-xml (sin DTD ni entidades externas) y validacion XSD.
//!
//! Fase 0: solo el esqueleto del crate. La funcionalidad llega en su fase
//! segun `requisitos_proyecto_facturacion_docker_rust.md`.
#![forbid(unsafe_code)]

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-ubl");
        assert!(!VERSION.is_empty());
    }
}
