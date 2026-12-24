//! Autenticación por API key con alcance por emisor.
//!
//! # Por qué API key y no JWT
//!
//! Es la opción más simple que es segura para un único integrador (el ERP)
//! por emisor: no hay emisor de tokens, ni rotación de llaves de firma, ni
//! validación de `alg`/`exp`/`aud` que configurar mal. La seguridad depende
//! de que la llave sea larga y aleatoria (≥ 32 bytes), viaje solo por TLS
//! (mTLS o terminación TLS delante de la API en producción) y se guarde
//! solo su hash.
//!
//! # Formato
//!
//! - Cabecera: `Authorization: Bearer <token>` (32 a 256 caracteres ASCII
//!   visibles; recomendado `fe_<cliente>_<64 hex>`).
//! - Archivo (Docker secret `FE_API_CLAVES_ARCHIVO`), una línea por cliente:
//!   `<id_cliente> <nit_emisor> <sha256_hex_del_token> [permisos]`; `#`
//!   comenta. `permisos` (opcional) es una lista separada por comas; el
//!   único que existe es `contingencia` (activar y restablecer el modo
//!   contingencia del emisor, [`crate::contingencia`]). Sin permisos el
//!   cliente solo emite, consulta y usa el buzón. El
//!   archivo **no** contiene los tokens: solo su SHA-256 (un token de alta
//!   entropía no necesita una KDF lenta).
//! - Verificación: SHA-256 del token presentado comparado en **tiempo
//!   constante** (`aws_lc_rs::constant_time`) contra **todas** las entradas,
//!   sin salida temprana.
//! - Alcance: el cliente solo actúa sobre el emisor de su línea; los
//!   documentos de otros emisores responden 404.

use std::path::Path;

use aws_lc_rs::{constant_time, digest};
use zeroize::Zeroizing;

/// Cliente autenticado (extensión de la petición).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cliente {
    /// Identificador del cliente (no secreto; va a logs y auditoría).
    pub id: String,
    /// NIT del emisor sobre el que tiene alcance.
    pub nit: String,
    /// Puede activar y restablecer la contingencia del emisor (permiso
    /// `contingencia` del archivo de claves).
    pub contingencia: bool,
}

#[derive(Clone)]
struct Entrada {
    cliente: Cliente,
    hash: [u8; 32],
}

/// Tabla de clientes. `Debug` no muestra los hashes.
#[derive(Clone, Default)]
pub struct ClavesApi {
    entradas: Vec<Entrada>,
}

impl std::fmt::Debug for ClavesApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClavesApi")
            .field("clientes", &self.entradas.len())
            .finish()
    }
}

/// Tamaño máximo del archivo de claves.
const MAX_ARCHIVO: u64 = 64 * 1024;

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, par) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(par).ok()?, 16).ok()?;
    }
    Some(out)
}

fn id_valido(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// SHA-256 de un token (para generar la línea del archivo).
#[must_use]
pub fn hash_token(token: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, token.as_bytes()).as_ref());
    out
}

impl ClavesApi {
    /// Interpreta el contenido del archivo.
    ///
    /// # Errors
    /// Mensaje con el número de línea (sin el contenido).
    pub fn analizar(texto: &str) -> Result<Self, String> {
        let mut entradas = Vec::new();
        for (i, linea) in texto.lines().enumerate() {
            let linea = linea.trim();
            if linea.is_empty() || linea.starts_with('#') {
                continue;
            }
            let n = i.saturating_add(1);
            let campos: Vec<&str> = linea.split_whitespace().collect();
            let (id, nit, hash, permisos) = match campos.as_slice() {
                [id, nit, hash] => (id, nit, hash, None),
                [id, nit, hash, p] => (id, nit, hash, Some(*p)),
                _ => return Err(format!("línea {n}: se esperan 3 o 4 campos")),
            };
            let mut contingencia = false;
            for p in permisos.into_iter().flat_map(|p| p.split(',')) {
                match p {
                    "contingencia" => contingencia = true,
                    _ => return Err(format!("línea {n}: permiso desconocido")),
                }
            }
            if !id_valido(id) {
                return Err(format!("línea {n}: id de cliente inválido"));
            }
            if !(5..=15).contains(&nit.len()) || !nit.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("línea {n}: NIT inválido"));
            }
            let hash = hex32(&hash.to_ascii_lowercase())
                .ok_or_else(|| format!("línea {n}: hash SHA-256 inválido"))?;
            if entradas.iter().any(|e: &Entrada| e.cliente.id == *id) {
                return Err(format!("línea {n}: id de cliente repetido"));
            }
            entradas.push(Entrada {
                cliente: Cliente {
                    id: (*id).to_owned(),
                    nit: (*nit).to_owned(),
                    contingencia,
                },
                hash,
            });
        }
        Ok(Self { entradas })
    }

    /// Lee el archivo de claves.
    ///
    /// # Errors
    /// Mensaje sin contenido.
    pub fn leer(ruta: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(ruta).map_err(|_| "no se pudo leer el archivo de claves")?;
        if meta.len() > MAX_ARCHIVO {
            return Err("archivo de claves demasiado grande".into());
        }
        let texto = Zeroizing::new(
            std::fs::read_to_string(ruta).map_err(|_| "no se pudo leer el archivo de claves")?,
        );
        Self::analizar(&texto)
    }

    /// Cantidad de clientes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entradas.len()
    }

    /// `true` si no hay clientes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entradas.is_empty()
    }

    /// Verifica un token en tiempo constante respecto del contenido. Solo
    /// acepta tokens con el formato de [`token_valido`] (≥ 128 bits
    /// aleatorios).
    #[must_use]
    pub fn verificar(&self, token: &str) -> Option<Cliente> {
        if !token_valido(token) {
            return None;
        }
        let h = hash_token(token);
        let mut encontrado: Option<&Entrada> = None;
        for e in &self.entradas {
            // Sin salida temprana: se comparan todas las entradas.
            let igual = constant_time::verify_slices_are_equal(&h, &e.hash).is_ok();
            if igual && encontrado.is_none() {
                encontrado = Some(e);
            }
        }
        encontrado.map(|e| e.cliente.clone())
    }
}

/// Formato obligatorio de los tokens: `fe_<etiqueta>_<hex>`, con
/// `<etiqueta>` en `[a-z0-9-]{1,32}` y `<hex>` de 32 a 128 dígitos
/// hexadecimales en minúscula, es decir, al menos 128 bits aleatorios.
///
/// El archivo de claves solo trae el SHA-256 de cada token, así que la
/// entropía no se puede comprobar al cargarlo: se exige al presentarlo (un
/// token débil nunca autentica, aunque su hash esté en el archivo) y
/// `scripts/generar-secretos-dev.sh` los genera con 192 bits.
#[must_use]
pub fn token_valido(token: &str) -> bool {
    let Some(resto) = token.strip_prefix("fe_") else {
        return false;
    };
    let Some((etiqueta, aleatorio)) = resto.rsplit_once('_') else {
        return false;
    };
    (1..=32).contains(&etiqueta.len())
        && etiqueta
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (32..=128).contains(&aleatorio.len())
        && aleatorio
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Extrae el token de `Authorization: Bearer <token>`.
#[must_use]
pub fn token_bearer(valor: &str) -> Option<&str> {
    let (esquema, token) = valor.split_once(' ')?;
    esquema
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // Tokens ficticios de prueba.
    const T1: &str = "fe_erp_0123456789abcdef0123456789abcdef";
    const T2: &str = "fe_otro_fedcba9876543210fedcba9876543210";

    fn claves() -> ClavesApi {
        ClavesApi::analizar(&format!(
            "# comentario\nerp 900373076 {}\n\notro 900108281 {}\n",
            hex(&hash_token(T1)),
            hex(&hash_token(T2)).to_uppercase()
        ))
        .unwrap()
    }

    #[test]
    fn verifica_y_asigna_alcance() {
        let c = claves();
        assert_eq!(c.len(), 2);
        assert_eq!(c.verificar(T1).map(|c| c.nit), Some("900373076".into()));
        assert_eq!(c.verificar(T2).map(|c| c.id), Some("otro".into()));
        assert!(
            c.verificar("fe_erp_0123456789abcdef0123456789abcdee")
                .is_none()
        );
        assert!(c.verificar("corto").is_none());
        assert!(c.verificar(&format!("{T1} ")).is_none());
        assert!(!format!("{c:?}").contains(&hex(&hash_token(T1))));
    }

    #[test]
    fn permiso_de_contingencia() {
        let c = ClavesApi::analizar(&format!(
            "erp 900373076 {}\nops 900373076 {} contingencia\n",
            hex(&hash_token(T1)),
            hex(&hash_token(T2))
        ))
        .unwrap();
        assert_eq!(c.verificar(T1).map(|c| c.contingencia), Some(false));
        assert_eq!(c.verificar(T2).map(|c| c.contingencia), Some(true));
        assert!(
            ClavesApi::analizar(&format!("x 900373076 {} admin", "0".repeat(64))).is_err(),
            "permiso desconocido"
        );
        assert!(ClavesApi::analizar(&format!("x 900373076 {} a b", "0".repeat(64))).is_err());
    }

    #[test]
    fn archivo_invalido() {
        assert!(ClavesApi::analizar("erp 900373076").is_err());
        assert!(ClavesApi::analizar("erp 90037307X 00").is_err());
        assert!(ClavesApi::analizar(&format!("e/rp 900373076 {}", "0".repeat(64))).is_err());
        assert!(
            ClavesApi::analizar(&format!("a 900373076 {0}\na 900373076 {0}", "0".repeat(64)))
                .is_err()
        );
    }

    #[test]
    fn formato_y_entropia_del_token() {
        assert!(token_valido(T1));
        assert!(token_valido(&format!("fe_erp-1_{}", "a".repeat(128))));
        // Menos de 128 bits.
        assert!(!token_valido("fe_erp_0123456789abcdef0123456789abcde"));
        // Mayúsculas, otro prefijo, sin etiqueta, demasiado largo.
        assert!(!token_valido("fe_erp_0123456789ABCDEF0123456789abcdef"));
        assert!(!token_valido("xx_erp_0123456789abcdef0123456789abcdef"));
        assert!(!token_valido("fe__0123456789abcdef0123456789abcdef"));
        assert!(!token_valido(&format!("fe_erp_{}", "a".repeat(129))));
        // Con el hash en el archivo, un token débil igual no autentica.
        let debil = "fe_erp_0000";
        let c = ClavesApi::analizar(&format!("d 900373076 {}", hex(&hash_token(debil)))).unwrap();
        assert!(c.verificar(debil).is_none());
    }

    #[test]
    fn bearer() {
        assert_eq!(token_bearer("Bearer abc"), Some("abc"));
        assert_eq!(token_bearer("bearer abc"), Some("abc"));
        assert_eq!(token_bearer("Basic abc"), None);
        assert_eq!(token_bearer("Bearer "), None);
    }
}
