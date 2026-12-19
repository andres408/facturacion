//! Clave técnica y PIN del software.
//!
//! Sin `Debug`, `Display`, `Clone` ni serde: no se pueden imprimir, copiar ni
//! serializar por accidente. Solo este crate lee su valor.
//!
//! ```compile_fail
//! let c = fe_crypto::ClaveTecnica::nueva(String::from("x")).unwrap();
//! println!("{c:?}");
//! ```
//!
//! ```compile_fail
//! let p = fe_crypto::PinSoftware::nuevo(String::from("1")).unwrap();
//! let _ = format!("{p}");
//! ```
//!
//! ```compile_fail
//! let p = fe_crypto::PinSoftware::nuevo(String::from("1")).unwrap();
//! let _ = p.clone();
//! ```

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::error::ErrorCrypto;

/// Valida y envuelve un secreto; si no es válido, lo borra de memoria.
fn envolver(texto: String, secreto: &'static str) -> Result<SecretString, ErrorCrypto> {
    let texto = Zeroizing::new(texto);
    let valido = !texto.is_empty() && !texto.chars().any(|c| c.is_whitespace() || c.is_control());
    if !valido {
        return Err(ErrorCrypto::SecretoInvalido { secreto });
    }
    Ok(SecretString::from(texto.as_str()))
}

/// Clave técnica del rango de numeración (`ClTec`, §11.6): la entrega la DIAN
/// con `GetNumberingRange`; no aparece en el XML. Viene de Vault.
pub struct ClaveTecnica(SecretString);

impl ClaveTecnica {
    /// Envuelve la clave técnica.
    ///
    /// # Errors
    /// [`ErrorCrypto::SecretoInvalido`] si está vacía o trae espacios o
    /// caracteres de control (el texto rechazado se borra de memoria).
    pub fn nueva(texto: String) -> Result<Self, ErrorCrypto> {
        envolver(texto, "clave técnica").map(Self)
    }

    /// Envuelve un [`SecretString`] ya leído (por ejemplo de Vault).
    ///
    /// # Errors
    /// Como [`ClaveTecnica::nueva`].
    pub fn desde_secreto(secreto: &SecretString) -> Result<Self, ErrorCrypto> {
        Self::nueva(secreto.expose_secret().to_owned())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }
}

/// PIN del software registrado en el catálogo de participantes (§11.4 y
/// §11.8): se usa en el CUDE y en el `SoftwareSecurityCode`; no aparece en
/// el XML. Viene de Vault.
pub struct PinSoftware(SecretString);

impl PinSoftware {
    /// Envuelve el PIN.
    ///
    /// # Errors
    /// [`ErrorCrypto::SecretoInvalido`] si está vacío o trae espacios o
    /// caracteres de control (el texto rechazado se borra de memoria).
    pub fn nuevo(texto: String) -> Result<Self, ErrorCrypto> {
        envolver(texto, "PIN del software").map(Self)
    }

    /// Envuelve un [`SecretString`] ya leído (por ejemplo de Vault).
    ///
    /// # Errors
    /// Como [`PinSoftware::nuevo`].
    pub fn desde_secreto(secreto: &SecretString) -> Result<Self, ErrorCrypto> {
        Self::nuevo(secreto.expose_secret().to_owned())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.expose_secret().as_bytes()
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn rechaza_vacios_y_espacios() {
        for malo in ["", " 123", "123\n", "12 3", "\t", "12\u{0}3"] {
            assert_eq!(
                PinSoftware::nuevo(malo.to_owned()).err(),
                Some(ErrorCrypto::SecretoInvalido {
                    secreto: "PIN del software"
                }),
                "{malo:?}"
            );
            assert!(ClaveTecnica::nueva(malo.to_owned()).is_err());
        }
        assert!(PinSoftware::nuevo("12345".to_owned()).is_ok());
        assert!(ClaveTecnica::desde_secreto(&SecretString::from("abc")).is_ok());
    }

    #[test]
    fn error_no_revela_el_secreto() {
        let e = ClaveTecnica::nueva("secreto con espacio".to_owned())
            .err()
            .map(|e| format!("{e} {e:?}"))
            .unwrap_or_default();
        assert!(!e.contains("secreto con"), "{e}");
    }
}
