//! Errores de `fe-crypto`.

/// Error de `fe-crypto`. Nunca incluye el valor de un secreto.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorCrypto {
    /// La clave técnica o el PIN están vacíos o traen espacios o caracteres
    /// de control (por ejemplo un salto de línea al leerlos de un archivo).
    #[error("{secreto} inválido: vacío o con espacios o caracteres de control")]
    SecretoInvalido {
        /// `"clave técnica"` o `"PIN del software"`.
        secreto: &'static str,
    },
    /// Un campo de la cadena del CUFE/CUDE está vacío o trae caracteres no
    /// permitidos.
    #[error("campo {campo} inválido para el CUFE/CUDE")]
    CampoInvalido {
        /// Nombre del campo (`NumFac`, `NitOFE`, ...).
        campo: &'static str,
    },
}
