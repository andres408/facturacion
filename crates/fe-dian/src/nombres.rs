//! Nombres de archivo de los documentos y del ZIP (anexo §6.5.7 y §6.5.8,
//! pág. 303-305).
//!
//! ```text
//! XML: <tt><nnnnnnnnnn><ppp><aa><dddddddd>.xml   tt = fv | nc | nd | ar | ad
//! ZIP: z<nnnnnnnnnn><ppp><aa><dddddddd>.zip
//! ```
//!
//! - `nnnnnnnnnn`: NIT del facturador **sin DV**, 10 dígitos, ceros a la
//!   izquierda.
//! - `ppp`: código asignado por la DIAN al proveedor tecnológico; `000`
//!   para software propio, `001` facturación gratuita DIAN (pág. 304).
//! - `aa`: dos últimos dígitos del año en vigencia.
//! - `dddddddd`: consecutivo de archivos enviados, **8 dígitos
//!   hexadecimales**, ceros a la izquierda, `00000001` a `FFFFFFFF`; se
//!   reinicia en `00000001` cada 1 de enero (pág. 304). Hay un consecutivo
//!   por tipo de archivo (los ejemplos numeran "la primera nota crédito",
//!   "la tercera nota débito", ...) y otro para los ZIP ("consecutivo del
//!   paquete de archivos comprimidos enviados", pág. 305).
//!
//! **Inconsistencia del anexo:** el ejemplo de "la décima primera factura"
//! es `fv08001972680001900000011.xml` (y `z...00000011.zip`), que es el 11
//! en decimal; en hexadecimal sería `0000000B`. Se sigue la regla escrita
//! (hexadecimal, en mayúsculas como el rango `FFFFFFFF`); los demás ejemplos
//! (1, 3, 8) son iguales en ambas bases y se usan como vectores.

use std::collections::BTreeMap;

/// Código `ppp` del software propio (pág. 304).
pub const PPP_SOFTWARE_PROPIO: &str = "000";

/// Tipo de archivo.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum TipoArchivo {
    /// `fv`: factura de venta.
    FacturaVenta,
    /// `nc`: nota crédito.
    NotaCredito,
    /// `nd`: nota débito.
    NotaDebito,
    /// `ar`: `ApplicationResponse` (eventos).
    ApplicationResponse,
    /// `ad`: `AttachedDocument`.
    AttachedDocument,
    /// `z`: ZIP enviado a la DIAN.
    Zip,
}

impl TipoArchivo {
    /// Prefijo del nombre.
    #[must_use]
    pub const fn prefijo(self) -> &'static str {
        match self {
            Self::FacturaVenta => "fv",
            Self::NotaCredito => "nc",
            Self::NotaDebito => "nd",
            Self::ApplicationResponse => "ar",
            Self::AttachedDocument => "ad",
            Self::Zip => "z",
        }
    }

    /// Extensión.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            _ => "xml",
        }
    }
}

/// Error al armar un nombre.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorNombre {
    /// El NIT no son 1 a 10 dígitos (sin DV).
    #[error("NIT inválido para el nombre de archivo (1 a 10 dígitos, sin DV)")]
    Nit,
    /// `ppp` no son 3 dígitos.
    #[error("código ppp inválido (3 dígitos)")]
    Ppp,
    /// Consecutivo en cero (el rango empieza en 00000001).
    #[error("consecutivo de archivo fuera de rango (1 a FFFFFFFF)")]
    Consecutivo,
    /// Año negativo.
    #[error("año inválido")]
    Anio,
}

/// Nombre de archivo según el anexo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NombreArchivo {
    tipo: TipoArchivo,
    texto: String,
}

impl NombreArchivo {
    /// Arma el nombre.
    ///
    /// # Errors
    /// [`ErrorNombre`] si algún componente no cumple el formato.
    pub fn nuevo(
        tipo: TipoArchivo,
        nit: &str,
        ppp: &str,
        anio: i32,
        consecutivo: u32,
    ) -> Result<Self, ErrorNombre> {
        if nit.is_empty() || nit.len() > 10 || !nit.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorNombre::Nit);
        }
        if ppp.len() != 3 || !ppp.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErrorNombre::Ppp);
        }
        if consecutivo == 0 {
            return Err(ErrorNombre::Consecutivo);
        }
        if anio < 0 {
            return Err(ErrorNombre::Anio);
        }
        let aa = anio.rem_euclid(100);
        Ok(Self {
            tipo,
            texto: format!("{}{nit:0>10}{ppp}{aa:02}{consecutivo:08X}", tipo.prefijo()),
        })
    }

    /// Nombre sin extensión.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.texto
    }

    /// Nombre con extensión.
    #[must_use]
    pub fn archivo(&self) -> String {
        format!("{}.{}", self.texto, self.tipo.extension())
    }

    /// Tipo.
    #[must_use]
    pub fn tipo(&self) -> TipoArchivo {
        self.tipo
    }
}

impl std::fmt::Display for NombreArchivo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.texto, self.tipo.extension())
    }
}

/// Consecutivos de archivos enviados, por tipo y año (se reinician cada 1
/// de enero). Serializable para persistirlo entre ejecuciones (en la
/// Fase 5 vivirá en PostgreSQL, dentro de la transacción del envío).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContadorArchivos {
    /// Año al que corresponden los consecutivos.
    pub anio: i32,
    /// Último consecutivo usado por tipo.
    pub ultimos: BTreeMap<TipoArchivo, u32>,
}

impl ContadorArchivos {
    /// Reserva el siguiente consecutivo de `tipo` en `anio`.
    ///
    /// # Errors
    /// [`ErrorNombre::Consecutivo`] si se agotó `FFFFFFFF`.
    pub fn siguiente(&mut self, tipo: TipoArchivo, anio: i32) -> Result<u32, ErrorNombre> {
        if anio != self.anio {
            self.anio = anio;
            self.ultimos.clear();
        }
        let ultimo = self.ultimos.entry(tipo).or_insert(0);
        let nuevo = ultimo.checked_add(1).ok_or(ErrorNombre::Consecutivo)?;
        *ultimo = nuevo;
        Ok(nuevo)
    }

    /// Reserva y arma el siguiente nombre.
    ///
    /// # Errors
    /// [`ErrorNombre`].
    pub fn nombre(
        &mut self,
        tipo: TipoArchivo,
        nit: &str,
        ppp: &str,
        anio: i32,
    ) -> Result<NombreArchivo, ErrorNombre> {
        // Se valida antes de consumir el consecutivo.
        NombreArchivo::nuevo(tipo, nit, ppp, anio, 1)?;
        let n = self.siguiente(tipo, anio)?;
        NombreArchivo::nuevo(tipo, nit, ppp, anio, n)
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    /// Ejemplos del anexo (pág. 303-305), NIT 800197268, software propio,
    /// 2019.
    #[test]
    fn vectores_del_anexo() {
        let n = |t, c| {
            NombreArchivo::nuevo(t, "800197268", PPP_SOFTWARE_PROPIO, 2019, c)
                .unwrap_or_else(|e| panic!("{e}"))
                .archivo()
        };
        assert_eq!(
            n(TipoArchivo::NotaCredito, 1),
            "nc08001972680001900000001.xml"
        );
        assert_eq!(
            n(TipoArchivo::NotaDebito, 3),
            "nd08001972680001900000003.xml"
        );
        assert_eq!(
            n(TipoArchivo::ApplicationResponse, 8),
            "ar08001972680001900000008.xml"
        );
        assert_eq!(
            n(TipoArchivo::AttachedDocument, 1),
            "ad08001972680001900000001.xml"
        );
        // La "décima primera factura": regla escrita (hexadecimal). El
        // anexo muestra 00000011 (ver la documentación del módulo).
        assert_eq!(
            n(TipoArchivo::FacturaVenta, 11),
            "fv0800197268000190000000B.xml"
        );
        assert_eq!(n(TipoArchivo::Zip, 17), "z08001972680001900000011.zip");
        assert_eq!(
            n(TipoArchivo::FacturaVenta, u32::MAX),
            "fv080019726800019FFFFFFFF.xml"
        );
    }

    #[test]
    fn longitudes_constantes() {
        for t in [
            TipoArchivo::FacturaVenta,
            TipoArchivo::NotaCredito,
            TipoArchivo::Zip,
        ] {
            let a = NombreArchivo::nuevo(t, "1", "000", 2026, 1).map(|n| n.base().len());
            assert_eq!(a, Ok(t.prefijo().len() + 23));
        }
    }

    #[test]
    fn errores() {
        let t = TipoArchivo::FacturaVenta;
        assert_eq!(
            NombreArchivo::nuevo(t, "12345678901", "000", 2026, 1),
            Err(ErrorNombre::Nit)
        );
        assert_eq!(
            NombreArchivo::nuevo(t, "90037307-6", "000", 2026, 1),
            Err(ErrorNombre::Nit)
        );
        assert_eq!(
            NombreArchivo::nuevo(t, "900373076", "00", 2026, 1),
            Err(ErrorNombre::Ppp)
        );
        assert_eq!(
            NombreArchivo::nuevo(t, "900373076", "000", 2026, 0),
            Err(ErrorNombre::Consecutivo)
        );
    }

    #[test]
    fn contador_por_tipo_y_reinicio_anual() {
        let mut c = ContadorArchivos::default();
        assert_eq!(c.siguiente(TipoArchivo::FacturaVenta, 2026), Ok(1));
        assert_eq!(c.siguiente(TipoArchivo::FacturaVenta, 2026), Ok(2));
        assert_eq!(c.siguiente(TipoArchivo::NotaCredito, 2026), Ok(1));
        assert_eq!(c.siguiente(TipoArchivo::Zip, 2026), Ok(1));
        // 1 de enero: todo vuelve a 1.
        assert_eq!(c.siguiente(TipoArchivo::FacturaVenta, 2027), Ok(1));
        assert_eq!(c.siguiente(TipoArchivo::NotaCredito, 2027), Ok(1));
        // Un NIT inválido no consume consecutivo.
        assert!(
            c.nombre(TipoArchivo::NotaCredito, "x", "000", 2027)
                .is_err()
        );
        assert_eq!(
            c.nombre(TipoArchivo::NotaCredito, "900373076", "000", 2027)
                .map(|n| n.archivo()),
            Ok("nc09003730760002700000002.xml".to_owned())
        );
        c.ultimos.insert(TipoArchivo::Zip, u32::MAX);
        assert_eq!(
            c.siguiente(TipoArchivo::Zip, 2027),
            Err(ErrorNombre::Consecutivo)
        );
    }
}
