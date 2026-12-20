//! TLS mutuo (opcional, apagado por defecto).
//!
//! El anexo (§7.5, pág. 323) habla de "TLS 1.2 con autenticación mutua",
//! aunque la autenticación del servicio va por WS-Security. Si el servidor
//! pide certificado de cliente, [`crate::ConfigCliente::tls_mutuo`]
//! presenta el **mismo certificado de firma**.
//!
//! Diseño: en lugar de exportar la llave privada del `.p12` (fe-crypto no
//! la entrega), la firma del handshake (`CertificateVerify`) se delega en
//! el [`Signer`] con un `ResolvesClientCert` / `SigningKey` propio. La
//! llave nunca sale del firmador (aws-lc, borrada al soltarlo).
//!
//! Restricciones:
//! - solo TLS 1.2: el firmador hace RSA PKCS#1 v1.5 y TLS 1.3 exige
//!   RSA-PSS en `CertificateVerify`;
//! - solo firmadores **locales** (`.p12` / memoria): `rustls` llama a la
//!   firma dentro del handshake, en el runtime `tokio`. Con Vault Transit
//!   (HTTP bloqueante) no se debe usar; ver `docs/habilitacion.md`.

use std::sync::Arc;

use fe_crypto::{AlgoritmoFirma, Certificado, Signer};
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, Signer as FirmaTls, SigningKey};
use rustls::{SignatureAlgorithm, SignatureScheme};

use crate::error::ErrorDian;

/// Llave de cliente TLS que delega en el firmador.
struct LlaveCliente {
    firmador: Arc<dyn Signer>,
}

impl std::fmt::Debug for LlaveCliente {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LlaveCliente")
    }
}

impl SigningKey for LlaveCliente {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn FirmaTls>> {
        offered
            .contains(&SignatureScheme::RSA_PKCS1_SHA256)
            .then(|| {
                Box::new(Firma {
                    firmador: Arc::clone(&self.firmador),
                }) as Box<dyn FirmaTls>
            })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

struct Firma {
    firmador: Arc<dyn Signer>,
}

impl std::fmt::Debug for Firma {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FirmaTls")
    }
}

impl FirmaTls for Firma {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.firmador
            .firmar(message)
            .map_err(|_| rustls::Error::General("firma del certificado de cliente".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::RSA_PKCS1_SHA256
    }
}

/// Siempre el mismo certificado (el de firma) y su llave delegada.
#[derive(Debug)]
struct Resolvedor(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for Resolvedor {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        sigschemes
            .contains(&SignatureScheme::RSA_PKCS1_SHA256)
            .then(|| Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// `ClientConfig` de rustls con las anclas fijadas (sin almacén del
/// sistema), solo TLS 1.2 y el certificado de firma como certificado de
/// cliente.
///
/// # Errors
/// [`ErrorDian::Configuracion`].
pub(crate) fn config_mutuo(
    anclas: &[Certificado],
    firmador: Arc<dyn Signer>,
) -> Result<rustls::ClientConfig, ErrorDian> {
    if firmador.algoritmo() != AlgoritmoFirma::RsaSha256 {
        return Err(ErrorDian::Configuracion(
            "TLS mutuo: el firmador debe usar RSA-SHA256",
        ));
    }
    let mut raices = rustls::RootCertStore::empty();
    for a in anclas {
        raices
            .add(CertificateDer::from(a.der().to_vec()))
            .map_err(|_| ErrorDian::Configuracion("ancla TLS inválida"))?;
    }
    let cadena: Vec<CertificateDer<'static>> = firmador
        .cadena()
        .certificados()
        .iter()
        .map(|c| CertificateDer::from(c.der().to_vec()))
        .collect();
    let llave = Arc::new(CertifiedKey::new(
        cadena,
        Arc::new(LlaveCliente { firmador }),
    ));
    let proveedor = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(proveedor)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map_err(|_| ErrorDian::Configuracion("TLS 1.2 no disponible"))?
        .with_root_certificates(raices)
        .with_client_cert_resolver(Arc::new(Resolvedor(llave)));
    Ok(config)
}
