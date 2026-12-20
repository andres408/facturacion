//! ZIP de los documentos (deflate) y lectura acotada.
//!
//! **Determinista:** las mismas entradas dan los mismos bytes. Cada entrada
//! lleva la fecha DOS mínima (1980-01-01 00:00:00), permisos `0644`, sin
//! campos extra (ni marcas de tiempo extendidas, ni UID/GID del host), sin
//! comentario y en el orden recibido. El ZIP no depende del reloj, de la
//! zona horaria ni del usuario que lo arma.
//!
//! La lectura ([`desempaquetar`]) limita el número de entradas, el tamaño
//! descomprimido de cada una y el total (bombas ZIP), y rechaza nombres con
//! rutas (`/`, `\`, `..`), duplicados y directorios.
//!
//! Comprimir es trabajo de CPU: desde `tokio`, en `spawn_blocking` (el
//! cliente lo hace así).

use std::io::{Cursor, Read as _, Write as _};

use ::zip::write::SimpleFileOptions;
use ::zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::anexo::{MAX_DOCUMENTOS_LOTE, MAX_NOMBRE_ARCHIVO, MAX_XML_BYTES, MAX_ZIP_ANEXO};

/// Error de empaquetado o lectura.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorZip {
    /// Sin archivos.
    #[error("el ZIP no tiene archivos")]
    Vacio,
    /// Nombre de entrada inválido.
    #[error("nombre de archivo inválido en el ZIP")]
    Nombre,
    /// Nombre repetido.
    #[error("nombre de archivo repetido en el ZIP")]
    Duplicado,
    /// Demasiadas entradas.
    #[error("el ZIP tiene más de {maximo} archivos")]
    DemasiadasEntradas {
        /// Máximo admitido.
        maximo: usize,
    },
    /// Una entrada o el total exceden el límite.
    #[error("el contenido del ZIP excede el tamaño máximo ({maximo} bytes)")]
    Tamano {
        /// Máximo admitido.
        maximo: usize,
    },
    /// ZIP corrupto o con un método no soportado.
    #[error("ZIP corrupto o no soportado")]
    Corrupto,
}

/// Límites de lectura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesZip {
    /// Entradas.
    pub max_entradas: usize,
    /// Bytes descomprimidos de cada entrada.
    pub max_bytes_entrada: usize,
    /// Bytes descomprimidos en total.
    pub max_bytes_total: usize,
    /// Bytes del ZIP.
    pub max_bytes_zip: usize,
}

impl Default for LimitesZip {
    /// Los del anexo: 50 documentos de 500 KB, ZIP de 50 MB.
    fn default() -> Self {
        Self {
            max_entradas: MAX_DOCUMENTOS_LOTE,
            max_bytes_entrada: MAX_XML_BYTES,
            max_bytes_total: MAX_DOCUMENTOS_LOTE.saturating_mul(MAX_XML_BYTES),
            max_bytes_zip: MAX_ZIP_ANEXO,
        }
    }
}

fn nombre_valido(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NOMBRE_ARCHIVO
        && n != "."
        && !n.contains("..")
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn opciones() -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default())
        .unix_permissions(0o644)
        .large_file(false)
}

/// Empaqueta `(nombre, contenido)` en un ZIP deflate determinista.
///
/// # Errors
/// [`ErrorZip::Vacio`], [`ErrorZip::Nombre`], [`ErrorZip::Duplicado`] o
/// [`ErrorZip::Corrupto`] si el escritor falla.
pub fn empaquetar(archivos: &[(&str, &[u8])]) -> Result<Vec<u8>, ErrorZip> {
    if archivos.is_empty() {
        return Err(ErrorZip::Vacio);
    }
    let mut vistos = std::collections::BTreeSet::new();
    let total: usize = archivos.iter().map(|(_, c)| c.len()).sum();
    let mut zw = ZipWriter::new(Cursor::new(Vec::with_capacity(total / 4 + 512)));
    for (nombre, contenido) in archivos {
        if !nombre_valido(nombre) {
            return Err(ErrorZip::Nombre);
        }
        if !vistos.insert(*nombre) {
            return Err(ErrorZip::Duplicado);
        }
        zw.start_file(*nombre, opciones())
            .map_err(|_| ErrorZip::Corrupto)?;
        zw.write_all(contenido).map_err(|_| ErrorZip::Corrupto)?;
    }
    zw.finish()
        .map(Cursor::into_inner)
        .map_err(|_| ErrorZip::Corrupto)
}

/// Lee todas las entradas de un ZIP con límites.
///
/// # Errors
/// [`ErrorZip`].
pub fn desempaquetar(
    datos: &[u8],
    limites: &LimitesZip,
) -> Result<Vec<(String, Vec<u8>)>, ErrorZip> {
    if datos.len() > limites.max_bytes_zip {
        return Err(ErrorZip::Tamano {
            maximo: limites.max_bytes_zip,
        });
    }
    let mut zip = ZipArchive::new(Cursor::new(datos)).map_err(|_| ErrorZip::Corrupto)?;
    if zip.is_empty() {
        return Err(ErrorZip::Vacio);
    }
    if zip.len() > limites.max_entradas {
        return Err(ErrorZip::DemasiadasEntradas {
            maximo: limites.max_entradas,
        });
    }
    let mut salida: Vec<(String, Vec<u8>)> = Vec::with_capacity(zip.len());
    let mut total: usize = 0;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|_| ErrorZip::Corrupto)?;
        if f.is_dir() {
            return Err(ErrorZip::Nombre);
        }
        let nombre = f.name().map_err(|_| ErrorZip::Nombre)?.into_owned();
        if !nombre_valido(&nombre) {
            return Err(ErrorZip::Nombre);
        }
        if salida.iter().any(|(n, _)| *n == nombre) {
            return Err(ErrorZip::Duplicado);
        }
        // No se confía en el tamaño declarado: se lee hasta el límite + 1.
        let tope = limites.max_bytes_entrada;
        let mut buf = Vec::with_capacity(tope.min(64 * 1024));
        let leido = (&mut f)
            .take(u64::try_from(tope).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| ErrorZip::Corrupto)?;
        if leido > tope {
            return Err(ErrorZip::Tamano { maximo: tope });
        }
        total = total.saturating_add(leido);
        if total > limites.max_bytes_total {
            return Err(ErrorZip::Tamano {
                maximo: limites.max_bytes_total,
            });
        }
        salida.push((nombre, buf));
    }
    Ok(salida)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn xml(n: usize) -> Vec<u8> {
        format!("<Invoice><cbc:ID>{n}</cbc:ID>{}</Invoice>", "x".repeat(n)).into_bytes()
    }

    #[test]
    fn determinista_e_ida_y_vuelta() {
        let a = xml(1000);
        let b = xml(10);
        let entradas = [("fv1.xml", a.as_slice()), ("nc1.xml", b.as_slice())];
        let z1 = empaquetar(&entradas).unwrap_or_default();
        let z2 = empaquetar(&entradas).unwrap_or_default();
        assert!(!z1.is_empty());
        assert_eq!(z1, z2, "mismos bytes");
        // Deflate comprime el relleno.
        assert!(z1.len() < a.len());
        let leido = desempaquetar(&z1, &LimitesZip::default()).unwrap_or_default();
        assert_eq!(
            leido,
            vec![("fv1.xml".to_owned(), a), ("nc1.xml".to_owned(), b)]
        );
        // Fecha DOS mínima (1980-01-01 00:00) en la cabecera local: hora 0
        // y fecha 0x0021 en los bytes 10..14.
        assert_eq!(&z1[0..4], b"PK\x03\x04");
        assert_eq!(&z1[10..14], &[0x00, 0x00, 0x21, 0x00]);
        // Sin campos extra en la cabecera local (longitud en los bytes 28..30).
        assert_eq!(&z1[28..30], &[0, 0]);
    }

    #[test]
    fn nombres_invalidos() {
        let c: &[u8] = b"<a/>";
        for n in ["", "../a.xml", "a/b.xml", "a\\b.xml", "a b.xml", "ñ.xml"] {
            assert_eq!(empaquetar(&[(n, c)]), Err(ErrorZip::Nombre), "{n}");
        }
        assert_eq!(
            empaquetar(&[("a.xml", c), ("a.xml", c)]),
            Err(ErrorZip::Duplicado)
        );
        assert_eq!(empaquetar(&[]), Err(ErrorZip::Vacio));
    }

    #[test]
    fn limites_de_lectura() {
        let grande = vec![b'a'; 4096];
        let z = empaquetar(&[("a.xml", &grande)]).unwrap_or_default();
        let l = LimitesZip {
            max_bytes_entrada: 1000,
            ..LimitesZip::default()
        };
        assert_eq!(
            desempaquetar(&z, &l),
            Err(ErrorZip::Tamano { maximo: 1000 })
        );
        let c: &[u8] = b"<a/>";
        let z = empaquetar(&[("a.xml", c), ("b.xml", c), ("c.xml", c)]).unwrap_or_default();
        let l = LimitesZip {
            max_entradas: 2,
            ..LimitesZip::default()
        };
        assert_eq!(
            desempaquetar(&z, &l),
            Err(ErrorZip::DemasiadasEntradas { maximo: 2 })
        );
        assert_eq!(
            desempaquetar(b"no es un zip", &LimitesZip::default()),
            Err(ErrorZip::Corrupto)
        );
    }
}
