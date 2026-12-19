//! [`FirmadorP12Local`]: llave de un `.p12`/`.pfx` cifrado. **Solo
//! desarrollo** (feature `firma-local`, desactivada por defecto).
//!
//! - La ruta apunta a un secreto montado (Docker/Kubernetes), legible solo
//!   por `fe-worker`; la contraseña llega en [`SecretString`] (de Vault).
//! - La llave PKCS#8 descifrada se copia a un `Zeroizing` y se carga en
//!   aws-lc (que la borra al liberarla); el archivo cifrado leído también se
//!   borra de memoria.
//! - Sin `Debug`, sin `Clone`, sin logs.
//!
//! Límite conocido: `p12-keystore` guarda internamente su propia copia de la
//! llave descifrada en un `Vec<u8>` que **no** borra al soltarla (no expone
//! acceso mutable). Esa copia vive solo durante [`FirmadorP12Local::abrir`].
//! Por eso este firmador es de desarrollo: en producción la llave está en
//! Vault Transit o en un HSM y el proceso nunca la ve.
//!
//! ```compile_fail
//! fn debug<T: std::fmt::Debug>() {}
//! debug::<fe_crypto::firmador::FirmadorP12Local>();
//! ```

use std::path::Path;

use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::{AlgoritmoFirma, ErrorFirmador, FirmadorMemoria, Signer};
use crate::x509::{CadenaCertificados, Certificado};

/// Firmador con la llave de un `.p12` local (solo desarrollo).
pub struct FirmadorP12Local {
    interno: FirmadorMemoria,
}

impl FirmadorP12Local {
    /// Abre el contenedor de `ruta` con `contrasena`.
    ///
    /// # Errors
    /// [`ErrorFirmador::Lectura`], [`ErrorFirmador::Contenedor`],
    /// [`ErrorFirmador::Llave`] o [`ErrorFirmador::Certificado`].
    pub fn abrir(ruta: &Path, contrasena: &SecretString) -> Result<Self, ErrorFirmador> {
        let datos = Zeroizing::new(std::fs::read(ruta).map_err(|_| ErrorFirmador::Lectura)?);
        Self::desde_bytes(&datos, contrasena)
    }

    /// Abre el contenedor desde memoria.
    ///
    /// # Errors
    /// Como [`FirmadorP12Local::abrir`].
    pub fn desde_bytes(datos: &[u8], contrasena: &SecretString) -> Result<Self, ErrorFirmador> {
        let almacen = KeyStore::from_pkcs12(
            datos,
            contrasena.expose_secret(),
            Pkcs12ImportPolicy::Strict,
        )
        .map_err(|_| ErrorFirmador::Contenedor)?;
        let (_, cadena) = almacen
            .private_key_chain()
            .ok_or(ErrorFirmador::Contenedor)?;
        let pkcs8 = Zeroizing::new(cadena.key().as_der().to_vec());
        let certificados = cadena
            .certs()
            .iter()
            .map(|c| Certificado::desde_der(c.as_der()))
            .collect::<Result<Vec<_>, _>>()?;
        let cadena = CadenaCertificados::nueva(certificados)?;
        drop(almacen);
        let interno = FirmadorMemoria::nuevo(&pkcs8, cadena, AlgoritmoFirma::RsaSha256)?;
        Ok(Self { interno })
    }
}

impl Signer for FirmadorP12Local {
    fn algoritmo(&self) -> AlgoritmoFirma {
        self.interno.algoritmo()
    }

    fn cadena(&self) -> &CadenaCertificados {
        self.interno.cadena()
    }

    fn firmar(&self, mensaje: &[u8]) -> Result<Vec<u8>, ErrorFirmador> {
        self.interno.firmar(mensaje)
    }
}
