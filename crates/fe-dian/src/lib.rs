//! `fe-dian`: Cliente SOAP de los servicios web DIAN: empaquetado ZIP + Base64, reintentos con backoff y circuit breaker.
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
        assert_eq!(NOMBRE, "fe-dian");
        assert!(!VERSION.is_empty());
    }
}
