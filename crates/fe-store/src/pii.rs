//! Cifrado de columnas con datos personales del adquirente (Ley 1581 de
//! 2012).
//!
//! # Diseño
//!
//! - **Minimización**: de cada adquirente se guarda solo la identificación
//!   (tipo, número y DV), el nombre o razón social y el correo (para la
//!   entrega de la parte B). Teléfono y dirección no se guardan en la base:
//!   solo viven dentro del XML firmado, en el almacén WORM.
//! - **Cifrado**: AES-256-GCM (`aws-lc-rs`, nonce aleatorio de 96 bits por
//!   valor). Formato de la columna: `nonce (12) || texto cifrado || tag (16)`.
//!   AAD = `"fe-pii-v1" || emisor_id || HMAC de la identificación || campo`:
//!   un valor cifrado no se puede mover a otra fila, a otro emisor ni a otra
//!   columna sin que falle el descifrado.
//! - **Deduplicación sin texto claro**: `identificacion_hmac` =
//!   HMAC-SHA256(`clave_hmac`, emisor_id || tipo || número).
//! - **Llaves**: una llave maestra de 32 bytes (Docker secret / Vault, en
//!   hexadecimal) de la que se derivan con HKDF-SHA256 la llave AEAD
//!   (`info = "fe-pii-aead-v1"`) y la de HMAC (`"fe-pii-hmac-v1"`). La
//!   columna `clave_version` marca con qué llave se cifró la fila; el upsert
//!   reemplaza siempre los tres valores cifrados junto con la versión.
//! - **Pendiente: rotación de la llave.** Hoy solo existe la versión 1. Rotar
//!   exige: cargar varias versiones a la vez (la vigente cifra; las viejas
//!   solo descifran), un job que re-cifre por lotes y actualice
//!   `clave_version`, y retirar la vieja al terminar. Ojo: la huella
//!   (`identificacion_hmac`) también depende de la llave; la rotación debe
//!   recalcularla o mantener la llave HMAC fija entre versiones.
//! - **Sin `Debug` útil**: [`ClavePii`] y [`AdquirenteCifrado`] no muestran
//!   contenido; los valores descifrados salen como [`SecretString`].

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::{hkdf, hmac};
use fe_domain::Tercero;
use secrecy::{ExposeSecret as _, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::ErrorStore;

const PREFIJO_AAD: &[u8] = b"fe-pii-v1";

/// Llave de cifrado de PII. Sin `Debug` del valor ni `Clone`.
pub struct ClavePii {
    version: i16,
    aead: RandomizedNonceKey,
    hmac: hmac::Key,
}

impl std::fmt::Debug for ClavePii {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClavePii")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

struct Largo(usize);
impl hkdf::KeyType for Largo {
    fn len(&self) -> usize {
        self.0
    }
}

fn desde_hex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut v = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for par in s.as_bytes().chunks(2) {
        let txt = std::str::from_utf8(par).ok()?;
        v.push(u8::from_str_radix(txt, 16).ok()?);
    }
    Some(v)
}

impl ClavePii {
    /// Llave a partir de 32 bytes en hexadecimal (64 caracteres).
    ///
    /// # Errors
    /// [`ErrorStore::Pii`] si no son 32 bytes en hexadecimal.
    pub fn desde_hex(version: i16, hex: &SecretString) -> Result<Self, ErrorStore> {
        let maestra = desde_hex(hex.expose_secret())
            .filter(|v| v.len() == 32)
            .ok_or(ErrorStore::Pii(
                "la llave debe ser de 32 bytes en hexadecimal",
            ))?;
        if version < 1 {
            return Err(ErrorStore::Pii("versión de llave inválida"));
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"fe-store-pii").extract(&maestra);
        let derivar = |info: &'static [u8]| -> Result<Zeroizing<[u8; 32]>, ErrorStore> {
            let mut k = Zeroizing::new([0u8; 32]);
            prk.expand(&[info], Largo(32))
                .and_then(|okm| okm.fill(k.as_mut()))
                .map_err(|_| ErrorStore::Pii("derivación"))?;
            Ok(k)
        };
        let k_aead = derivar(b"fe-pii-aead-v1")?;
        let k_hmac = derivar(b"fe-pii-hmac-v1")?;
        Ok(Self {
            version,
            aead: RandomizedNonceKey::new(&AES_256_GCM, k_aead.as_ref())
                .map_err(|_| ErrorStore::Pii("llave AEAD"))?,
            hmac: hmac::Key::new(hmac::HMAC_SHA256, k_hmac.as_ref()),
        })
    }

    /// Versión de la llave.
    #[must_use]
    pub const fn version(&self) -> i16 {
        self.version
    }

    /// HMAC de la identificación (deduplicación sin el número en claro).
    #[must_use]
    pub fn huella(&self, emisor_id: Uuid, tipo: &str, numero: &str) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.hmac);
        ctx.update(emisor_id.as_bytes());
        ctx.update(tipo.as_bytes());
        ctx.update(b"\x1f");
        ctx.update(numero.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }

    fn aad(emisor_id: Uuid, huella: &[u8; 32], campo: &str) -> Vec<u8> {
        let mut a = Vec::with_capacity(PREFIJO_AAD.len() + 16 + 32 + campo.len());
        a.extend_from_slice(PREFIJO_AAD);
        a.extend_from_slice(emisor_id.as_bytes());
        a.extend_from_slice(huella);
        a.extend_from_slice(campo.as_bytes());
        a
    }

    /// Cifra `valor` ligado a (emisor, huella, campo).
    ///
    /// # Errors
    /// [`ErrorStore::Pii`].
    pub fn cifrar(
        &self,
        emisor_id: Uuid,
        huella: &[u8; 32],
        campo: &str,
        valor: &str,
    ) -> Result<Vec<u8>, ErrorStore> {
        let mut datos = Zeroizing::new(valor.as_bytes().to_vec());
        let nonce = self
            .aead
            .seal_in_place_append_tag(Aad::from(Self::aad(emisor_id, huella, campo)), &mut *datos)
            .map_err(|_| ErrorStore::Pii("cifrado"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + datos.len());
        out.extend_from_slice(nonce.as_ref());
        out.extend_from_slice(&datos);
        Ok(out)
    }

    /// Descifra un valor de [`ClavePii::cifrar`].
    ///
    /// # Errors
    /// [`ErrorStore::Pii`] si el valor fue alterado o no corresponde a
    /// (emisor, huella, campo).
    pub fn descifrar(
        &self,
        emisor_id: Uuid,
        huella: &[u8; 32],
        campo: &str,
        cifrado: &[u8],
    ) -> Result<SecretString, ErrorStore> {
        if cifrado.len() < NONCE_LEN {
            return Err(ErrorStore::Pii("valor cifrado corto"));
        }
        let (n, resto) = cifrado.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(n).map_err(|_| ErrorStore::Pii("nonce"))?;
        let mut datos = Zeroizing::new(resto.to_vec());
        let claro = self
            .aead
            .open_in_place(
                nonce,
                Aad::from(Self::aad(emisor_id, huella, campo)),
                &mut datos,
            )
            .map_err(|_| ErrorStore::Pii("descifrado"))?;
        let texto = std::str::from_utf8(claro).map_err(|_| ErrorStore::Pii("UTF-8"))?;
        Ok(SecretString::from(texto))
    }

    /// Cifra los datos mínimos de un adquirente.
    ///
    /// # Errors
    /// [`ErrorStore::Pii`].
    pub fn cifrar_adquirente(
        &self,
        emisor_id: Uuid,
        t: &Tercero,
    ) -> Result<AdquirenteCifrado, ErrorStore> {
        let id = &t.identificacion;
        let tipo = id.tipo().as_code();
        let huella = self.huella(emisor_id, tipo, id.numero());
        let identificacion = Zeroizing::new(match id.dv() {
            Some(dv) => format!("{tipo}:{}-{dv}", id.numero()),
            None => format!("{tipo}:{}", id.numero()),
        });
        Ok(AdquirenteCifrado {
            emisor_id,
            identificacion_cifrada: self.cifrar(
                emisor_id,
                &huella,
                "identificacion",
                &identificacion,
            )?,
            razon_social_cifrada: self.cifrar(
                emisor_id,
                &huella,
                "razon_social",
                &t.razon_social,
            )?,
            correo_cifrado: t
                .correo
                .as_deref()
                .map(|c| self.cifrar(emisor_id, &huella, "correo", c))
                .transpose()?,
            identificacion_hmac: huella,
            clave_version: self.version,
        })
    }
}

/// Adquirente listo para guardar. `Debug` solo muestra tamaños.
pub struct AdquirenteCifrado {
    /// Emisor.
    pub emisor_id: Uuid,
    /// HMAC de la identificación.
    pub identificacion_hmac: [u8; 32],
    /// `tipo:numero[-dv]` cifrado.
    pub identificacion_cifrada: Vec<u8>,
    /// Nombre o razón social cifrado.
    pub razon_social_cifrada: Vec<u8>,
    /// Correo cifrado.
    pub correo_cifrado: Option<Vec<u8>>,
    /// Versión de la llave.
    pub clave_version: i16,
}

impl std::fmt::Debug for AdquirenteCifrado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdquirenteCifrado")
            .field("emisor_id", &self.emisor_id)
            .field("clave_version", &self.clave_version)
            .field("con_correo", &self.correo_cifrado.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clave() -> ClavePii {
        // Llave ficticia de pruebas (no es un secreto real).
        ClavePii::desde_hex(1, &SecretString::from("11".repeat(32))).unwrap_or_else(|_| {
            unreachable!("llave de prueba válida");
        })
    }

    #[test]
    fn cifra_y_descifra_ligado_al_contexto() {
        let k = clave();
        let e = Uuid::new_v4();
        let h = k.huella(e, "13", "1020304050");
        let c = k.cifrar(e, &h, "correo", "persona@example.com").unwrap();
        assert!(!c.windows(7).any(|w| w == b"persona"));
        let d = k.descifrar(e, &h, "correo", &c).unwrap();
        assert_eq!(d.expose_secret(), "persona@example.com");
        // Otro campo, otro emisor u otra huella: falla.
        assert!(k.descifrar(e, &h, "razon_social", &c).is_err());
        assert!(k.descifrar(Uuid::new_v4(), &h, "correo", &c).is_err());
        let h2 = k.huella(e, "13", "1020304051");
        assert!(k.descifrar(e, &h2, "correo", &c).is_err());
        // Alterado: falla.
        let mut alterado = c.clone();
        if let Some(b) = alterado.last_mut() {
            *b ^= 1;
        }
        assert!(k.descifrar(e, &h, "correo", &alterado).is_err());
    }

    #[test]
    fn nonce_aleatorio() {
        let k = clave();
        let e = Uuid::new_v4();
        let h = k.huella(e, "31", "900108281");
        assert_ne!(
            k.cifrar(e, &h, "c", "x").unwrap(),
            k.cifrar(e, &h, "c", "x").unwrap()
        );
    }

    #[test]
    fn huella_estable_y_por_emisor() {
        let k = clave();
        let e = Uuid::new_v4();
        assert_eq!(k.huella(e, "31", "1"), k.huella(e, "31", "1"));
        assert_ne!(k.huella(e, "31", "1"), k.huella(Uuid::new_v4(), "31", "1"));
        assert_ne!(k.huella(e, "31", "12"), k.huella(e, "311", "2"));
    }

    #[test]
    fn llave_invalida() {
        assert!(ClavePii::desde_hex(1, &SecretString::from("abcd")).is_err());
        assert!(ClavePii::desde_hex(1, &SecretString::from("zz".repeat(32))).is_err());
        assert!(ClavePii::desde_hex(0, &SecretString::from("11".repeat(32))).is_err());
        let s = format!("{:?}", clave());
        assert!(!s.contains("11"));
    }
}
