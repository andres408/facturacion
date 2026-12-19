//! `fe-crypto`: CUFE/CUDE SHA-384, canonicalizacion C14N, firma XAdES-EPES y WS-Security; la llave nunca sale del HSM/Vault.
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
        assert_eq!(NOMBRE, "fe-crypto");
        assert!(!VERSION.is_empty());
    }
}
