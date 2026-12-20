//! Directorio de salida con permisos restrictivos y estado persistente.
//!
//! - Directorio `0700`; archivos `0600` (los XML y las respuestas tienen
//!   datos de terceros).
//! - `estado.json`: consecutivos de nombres de archivo
//!   ([`ContadorArchivos`]) y siguientes números de documento, para que un
//!   reenvío nunca repita número ni nombre.

use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use fe_dian::nombres::ContadorArchivos;
use serde::{Deserialize, Serialize};

use crate::flujo::ErrorCli;

/// Estado persistente entre ejecuciones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstadoPersistente {
    /// Consecutivos de nombres de archivo por tipo y año.
    pub archivos: ContadorArchivos,
    /// Siguiente número de factura dentro del rango (`None`: el primero).
    pub siguiente_factura: Option<u64>,
    /// Siguiente consecutivo de nota crédito.
    pub siguiente_nota_credito: u64,
    /// Siguiente consecutivo de nota débito.
    pub siguiente_nota_debito: u64,
}

/// Directorio de salida.
#[derive(Debug, Clone)]
pub struct Salida {
    raiz: PathBuf,
}

const ESTADO: &str = "estado.json";

fn io(ruta: &Path, e: &std::io::Error) -> ErrorCli {
    ErrorCli::Salida(format!("{}: {e}", ruta.display()))
}

impl Salida {
    /// Crea (o reutiliza) el directorio con permisos `0700`.
    ///
    /// # Errors
    /// [`ErrorCli::Salida`].
    pub fn crear(raiz: &Path) -> Result<Self, ErrorCli> {
        crear_dir(raiz)?;
        Ok(Self {
            raiz: raiz.to_path_buf(),
        })
    }

    /// Raíz.
    #[must_use]
    pub fn raiz(&self) -> &Path {
        &self.raiz
    }

    /// Escribe `relativa` (creando subdirectorios `0700`) con permisos
    /// `0600`, reemplazando el contenido.
    ///
    /// # Errors
    /// [`ErrorCli::Salida`] si la ruta sale del directorio o falla la
    /// escritura.
    pub fn escribir(&self, relativa: &str, datos: &[u8]) -> Result<PathBuf, ErrorCli> {
        let rel = Path::new(relativa);
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(ErrorCli::Salida(format!("ruta no permitida: {relativa}")));
        }
        let ruta = self.raiz.join(rel);
        if let Some(padre) = ruta.parent() {
            crear_dir(padre)?;
        }
        // Se escribe en un temporal y se renombra: nunca queda un archivo a
        // medias.
        let tmp = ruta.with_extension("tmp");
        {
            let mut f = abrir_0600(&tmp, false)?;
            f.write_all(datos).map_err(|e| io(&tmp, &e))?;
            f.sync_all().map_err(|e| io(&tmp, &e))?;
        }
        std::fs::rename(&tmp, &ruta).map_err(|e| io(&ruta, &e))?;
        Ok(ruta)
    }

    /// Escribe JSON legible.
    ///
    /// # Errors
    /// [`ErrorCli::Salida`].
    pub fn escribir_json<T: Serialize>(&self, relativa: &str, v: &T) -> Result<PathBuf, ErrorCli> {
        let mut t = serde_json::to_vec_pretty(v).map_err(|e| ErrorCli::Salida(e.to_string()))?;
        t.push(b'\n');
        self.escribir(relativa, &t)
    }

    /// Lee el estado persistente (vacío si no existe).
    ///
    /// # Errors
    /// [`ErrorCli::Salida`] si existe y no se puede leer.
    pub fn estado(&self) -> Result<EstadoPersistente, ErrorCli> {
        let ruta = self.raiz.join(ESTADO);
        match std::fs::read(&ruta) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| ErrorCli::Salida(format!("{ESTADO}: {e}")))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EstadoPersistente::default()),
            Err(e) => Err(io(&ruta, &e)),
        }
    }

    /// Guarda el estado persistente.
    ///
    /// # Errors
    /// [`ErrorCli::Salida`].
    pub fn guardar_estado(&self, e: &EstadoPersistente) -> Result<(), ErrorCli> {
        self.escribir_json(ESTADO, e).map(|_| ())
    }
}

/// Crea un archivo nuevo `0600` (falla si ya existe) para datos sensibles,
/// p. ej. la clave técnica de `fe-cli numeracion --guardar-clave`.
///
/// # Errors
/// [`ErrorCli::Salida`].
pub fn crear_archivo_secreto(ruta: &Path, datos: &[u8]) -> Result<(), ErrorCli> {
    let mut f = abrir_0600(ruta, true)?;
    f.write_all(datos).map_err(|e| io(ruta, &e))?;
    f.sync_all().map_err(|e| io(ruta, &e))
}

fn abrir_0600(ruta: &Path, nuevo: bool) -> Result<std::fs::File, ErrorCli> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if nuevo {
        o.create_new(true);
    } else {
        o.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let f = o.open(ruta).map_err(|e| io(ruta, &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io(ruta, &e))?;
    }
    Ok(f)
}

fn crear_dir(ruta: &Path) -> Result<(), ErrorCli> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        b.mode(0o700);
        b.create(ruta).map_err(|e| io(ruta, &e))?;
        std::fs::set_permissions(ruta, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io(ruta, &e))?;
    }
    #[cfg(not(unix))]
    b.create(ruta).map_err(|e| io(ruta, &e))?;
    Ok(())
}

#[cfg(test)]
mod pruebas {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn temporal(nombre: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fe-cli-{nombre}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[cfg(unix)]
    #[test]
    fn permisos_restrictivos() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = temporal("permisos");
        let s = Salida::crear(&d).unwrap();
        let r = s.escribir("respuestas/a.xml", b"<a/>").unwrap();
        let modo = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo(&d), 0o700);
        assert_eq!(modo(&d.join("respuestas")), 0o700);
        assert_eq!(modo(&r), 0o600);
        assert!(s.escribir("../fuera.xml", b"x").is_err());
        assert!(s.escribir("/etc/x", b"x").is_err());
        let k = d.join("clave.txt");
        crear_archivo_secreto(&k, b"x").unwrap();
        assert_eq!(modo(&k), 0o600);
        assert!(crear_archivo_secreto(&k, b"y").is_err(), "no sobrescribe");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn estado_persistente() {
        let d = temporal("estado");
        let s = Salida::crear(&d).unwrap();
        assert_eq!(s.estado().unwrap(), EstadoPersistente::default());
        let mut e = EstadoPersistente {
            siguiente_factura: Some(990_000_011),
            ..EstadoPersistente::default()
        };
        e.archivos
            .siguiente(fe_dian::nombres::TipoArchivo::FacturaVenta, 2026)
            .unwrap();
        s.guardar_estado(&e).unwrap();
        assert_eq!(s.estado().unwrap(), e);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
