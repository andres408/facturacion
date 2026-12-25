//! [`FirmadorVaultTransit`]: la llave vive en Vault (motor Transit) y el
//! proceso **nunca** la ve: envía el digest del `ds:SignedInfo` canónico y
//! recibe la firma.
//!
//! API (documentación oficial de Vault, "Transit secrets engine (API)",
//! sección *Sign data*): `POST /v1/<montaje>/sign/<llave>/<hash>` con
//! `input` = digest en Base64, `prehashed = true` y
//! `signature_algorithm = "pkcs1v15"` (el valor por defecto para RSA es
//! `pss`, que la DIAN no admite). Con `prehashed` y un hash distinto de
//! `none`, Vault arma el `DigestInfo` con el OID del hash (PKCS#1 v1.5 con
//! "DER null"), que es exactamente RSA-SHA256 de XML-DSig. Respuesta:
//! `data.signature = "vault:v<n>:<base64>"`.
//!
//! # Certificado de la ONAC y llave en Transit
//!
//! Transit guarda la llave; el certificado X.509 se asocia así (dos vías):
//!
//! 1. **CSR firmado por Transit (recomendado, la llave nunca existe fuera de
//!    Vault):** `POST /v1/transit/keys/<k>` con `type=rsa-2048` (o 3072) y
//!    `exportable=false`; `POST /v1/transit/keys/<k>/csr` devuelve un CSR
//!    PKCS#10 firmado con la llave de Transit; se entrega a la ECD acreditada
//!    por la ONAC; el certificado emitido y su cadena se guardan con
//!    `POST /v1/transit/keys/<k>/set-certificate` (`certificate_chain` en
//!    PEM, hoja primero). Este firmador recibe la misma cadena al crearse
//!    ([`FirmadorVaultTransit::nuevo`]) y [`FirmadorVaultTransit::verificar_llave`]
//!    comprueba que corresponde a la llave.
//! 2. **BYOK (si la ECD entrega un `.p12`):** `GET /v1/transit/wrapping_key`
//!    (RSA-4096), se envuelve la llave PKCS#8 con RSA-OAEP + AES-KWP en una
//!    máquina aislada y se importa con `POST /v1/transit/keys/<k>/import`
//!    (`exportable=false`); luego `set-certificate` igual que arriba. El
//!    `.p12` original se destruye o se guarda fuera de línea.
//!
//! Política de Vault mínima para `fe-worker`: solo `update` en
//! `transit/sign/<k>/sha2-256` (y `read` en `transit/keys/<k>` si se lee la
//! cadena de ahí). Rotar la llave exige un certificado nuevo.
//!
//! # Bloqueo
//!
//! Usa el cliente bloqueante de `reqwest` (rustls). [`Signer::firmar`] debe
//! llamarse fuera de las tareas asíncronas (`spawn_blocking` o
//! [`super::firmar_en_pool`]); el cliente se crea en la primera firma, ya en
//! ese contexto.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use zeroize::Zeroizing;

use super::{ErrorFirmador, Signer};
use crate::x509::{CadenaCertificados, Certificado};

/// Configuración del firmador.
pub struct ConfigVault {
    /// URL base de Vault, p. ej. `https://vault.interno:8200`.
    pub url: String,
    /// Punto de montaje de Transit (normalmente `transit`).
    pub montaje: String,
    /// Nombre de la llave en Transit.
    pub llave: String,
    /// Versión de la llave (`key_version` en `/sign`), fijada: la que
    /// corresponde al certificado de la cadena. Si Transit rota la llave,
    /// las firmas siguen saliendo con esta versión hasta que se cambie junto
    /// con el certificado. Debe ser >= 1.
    pub version_llave: u32,
    /// Archivo con el token de Vault (de `AppRole`; nunca el raíz en
    /// producción). Se lee en cada firma: el agente de Vault lo renueva.
    pub token_archivo: PathBuf,
    /// Anclas TLS de Vault (obligatorias con `https`; no se usa el almacén
    /// del sistema).
    pub anclas_tls: Vec<Certificado>,
    /// Tiempo máximo de cada solicitud.
    pub timeout: Duration,
    /// Admite `http://` (solo para el Vault de desarrollo del compose).
    pub permitir_http: bool,
}

/// Firmador con Vault Transit. Sin `Debug`.
pub struct FirmadorVaultTransit {
    config: ConfigVault,
    cadena: CadenaCertificados,
    cliente: Mutex<Option<reqwest::blocking::Client>>,
}

fn nombre_valido(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl FirmadorVaultTransit {
    /// Crea el firmador (no hace llamadas de red).
    ///
    /// # Errors
    /// [`ErrorFirmador::Configuracion`] si la URL no es `https://` (salvo
    /// `permitir_http`), faltan sus anclas TLS o el montaje o la llave traen
    /// caracteres no válidos.
    pub fn nuevo(config: ConfigVault, cadena: CadenaCertificados) -> Result<Self, ErrorFirmador> {
        let url = config.url.trim_end_matches('/');
        let esquema_ok =
            url.starts_with("https://") || (config.permitir_http && url.starts_with("http://"));
        if !esquema_ok {
            return Err(ErrorFirmador::Configuracion(
                "la URL de Vault debe ser https",
            ));
        }
        if url.starts_with("https://") && config.anclas_tls.is_empty() {
            return Err(ErrorFirmador::Configuracion(
                "faltan las anclas TLS de Vault",
            ));
        }
        if !nombre_valido(&config.montaje) || !nombre_valido(&config.llave) {
            return Err(ErrorFirmador::Configuracion("montaje o llave inválidos"));
        }
        if config.version_llave == 0 {
            return Err(ErrorFirmador::Configuracion("versión de llave en cero"));
        }
        if config.timeout.is_zero() {
            return Err(ErrorFirmador::Configuracion("timeout en cero"));
        }
        Ok(Self {
            config: ConfigVault {
                url: url.to_owned(),
                ..config
            },
            cadena,
            cliente: Mutex::new(None),
        })
    }

    fn cliente(&self) -> Result<reqwest::blocking::Client, ErrorFirmador> {
        let mut g = self.cliente.lock().map_err(|_| ErrorFirmador::Operacion)?;
        if let Some(c) = g.as_ref() {
            return Ok(c.clone());
        }
        let anclas = self
            .config
            .anclas_tls
            .iter()
            .map(|a| reqwest::Certificate::from_der(a.der()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ErrorFirmador::Configuracion("ancla TLS de Vault inválida"))?;
        let c = reqwest::blocking::Client::builder()
            .tls_certs_only(anclas)
            .timeout(self.config.timeout)
            .connect_timeout(self.config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ErrorFirmador::Configuracion("no se pudo crear el cliente HTTP"))?;
        *g = Some(c.clone());
        Ok(c)
    }

    fn token(&self) -> Result<reqwest::header::HeaderValue, ErrorFirmador> {
        let mut crudo = Zeroizing::new(Vec::new());
        std::fs::File::open(&self.config.token_archivo)
            .and_then(|f| std::io::Read::read_to_end(&mut std::io::Read::take(f, 8192), &mut crudo))
            .map_err(|_| ErrorFirmador::Configuracion("no se pudo leer el token de Vault"))?;
        let mut token = reqwest::header::HeaderValue::from_bytes(crudo.trim_ascii())
            .map_err(|_| ErrorFirmador::Configuracion("token inválido"))?;
        if token.is_empty() {
            return Err(ErrorFirmador::Configuracion("token de Vault vacío"));
        }
        token.set_sensitive(true);
        Ok(token)
    }

    /// Firma un mensaje y verifica la firma con el certificado del firmante:
    /// comprueba que la cadena corresponde a la llave de Transit.
    ///
    /// # Errors
    /// [`ErrorFirmador`]; [`ErrorFirmador::Llave`] si no corresponden.
    pub fn verificar_llave(&self) -> Result<(), ErrorFirmador> {
        let prueba = b"fe-crypto: prueba de correspondencia llave-certificado";
        let firma = self.firmar(prueba)?;
        if self
            .cadena
            .firmante()
            .verificar_rsa(self.algoritmo(), prueba, &firma)?
        {
            Ok(())
        } else {
            Err(ErrorFirmador::Llave)
        }
    }
}

impl Signer for FirmadorVaultTransit {
    fn cadena(&self) -> &CadenaCertificados {
        &self.cadena
    }

    fn firmar(&self, mensaje: &[u8]) -> Result<Vec<u8>, ErrorFirmador> {
        let alg = self.algoritmo();
        let url = format!(
            "{}/v1/{}/sign/{}/{}",
            self.config.url,
            self.config.montaje,
            self.config.llave,
            alg.hash_vault()
        );
        let cuerpo = serde_json::json!({
            "input": B64.encode(alg.digest(mensaje)),
            "prehashed": true,
            "signature_algorithm": "pkcs1v15",
            "key_version": self.config.version_llave,
        });
        let token = self.token()?;
        let resp = self
            .cliente()?
            .post(url)
            .header("X-Vault-Token", token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(cuerpo.to_string())
            .send()
            .map_err(|_| ErrorFirmador::Red)?;
        let estado = resp.status();
        if !estado.is_success() {
            return Err(ErrorFirmador::Remoto {
                estado: estado.as_u16(),
            });
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_RESPUESTA as u64)
        {
            return Err(ErrorFirmador::Respuesta);
        }
        let mut texto = Vec::with_capacity(4096);
        std::io::Read::read_to_end(
            &mut std::io::Read::take(resp, MAX_RESPUESTA as u64 + 1),
            &mut texto,
        )
        .map_err(|_| ErrorFirmador::Red)?;
        if texto.len() > MAX_RESPUESTA {
            return Err(ErrorFirmador::Respuesta);
        }
        let v: serde_json::Value =
            serde_json::from_slice(&texto).map_err(|_| ErrorFirmador::Respuesta)?;
        let firma = v
            .get("data")
            .and_then(|d| d.get("signature"))
            .and_then(serde_json::Value::as_str)
            .ok_or(ErrorFirmador::Respuesta)?;
        let (version, firma) = decodificar_firma(firma)?;
        if version != self.config.version_llave {
            return Err(ErrorFirmador::Respuesta);
        }
        Ok(firma)
    }
}

/// Tamaño máximo de la respuesta de `/sign` (una firma RSA-4096 en Base64
/// ocupa ~700 bytes).
const MAX_RESPUESTA: usize = 64 * 1024;

/// `vault:v<n>:<base64>` → (n, bytes).
fn decodificar_firma(s: &str) -> Result<(u32, Vec<u8>), ErrorFirmador> {
    let resto = s.strip_prefix("vault:v").ok_or(ErrorFirmador::Respuesta)?;
    let (version, b64) = resto.split_once(':').ok_or(ErrorFirmador::Respuesta)?;
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErrorFirmador::Respuesta);
    }
    let version = version.parse().map_err(|_| ErrorFirmador::Respuesta)?;
    Ok((
        version,
        B64.decode(b64).map_err(|_| ErrorFirmador::Respuesta)?,
    ))
}

#[cfg(all(test, feature = "pruebas"))]
mod pruebas {
    use super::*;

    #[test]
    fn formato_de_la_firma_de_vault() {
        assert_eq!(
            decodificar_firma("vault:v1:AAEC").ok(),
            Some((1, vec![0, 1, 2]))
        );
        assert_eq!(
            decodificar_firma("vault:v12:AA==").ok(),
            Some((12, vec![0]))
        );
        for malo in [
            "AAEC",
            "vault:v:AA",
            "vault:vx:AA",
            "vault:v1:@@",
            "vault:v1",
        ] {
            assert_eq!(
                decodificar_firma(malo),
                Err(ErrorFirmador::Respuesta),
                "{malo}"
            );
        }
    }

    #[test]
    fn nombres() {
        assert!(nombre_valido("fe-firma_1"));
        assert!(!nombre_valido("../sys"));
        assert!(!nombre_valido(""));
    }

    fn config(url: &str, token_archivo: PathBuf) -> ConfigVault {
        ConfigVault {
            url: url.into(),
            montaje: "transit".into(),
            llave: "firma".into(),
            version_llave: 1,
            token_archivo,
            anclas_tls: Vec::new(),
            timeout: Duration::from_secs(1),
            permitir_http: true,
        }
    }

    #[test]
    fn https_exige_anclas_y_el_token_se_relee() {
        let certs = Certificado::desde_pem(&crate::pruebas::PkiPruebas::global().raiz_pem).unwrap();
        let cadena = CadenaCertificados::nueva(certs).unwrap();
        let ruta = std::env::temp_dir().join(format!("fe-token-vault-{}", std::process::id()));
        assert!(matches!(
            FirmadorVaultTransit::nuevo(config("https://vault:8200", ruta.clone()), cadena.clone()),
            Err(ErrorFirmador::Configuracion(_))
        ));
        let f =
            FirmadorVaultTransit::nuevo(config("http://vault:8200", ruta.clone()), cadena).unwrap();
        assert!(f.token().is_err(), "sin archivo");
        for t in ["uno", "dos"] {
            std::fs::write(&ruta, format!("{t}\n")).unwrap();
            assert_eq!(f.token().unwrap(), t);
        }
        std::fs::write(&ruta, " \n").unwrap();
        assert!(f.token().is_err(), "vacío");
        std::fs::remove_file(&ruta).unwrap();
    }
}
