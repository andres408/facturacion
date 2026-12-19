//! Fechas en la hora legal de Colombia (UTC-05:00, sin horario de verano).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::error::ErrorDominio;

/// Desplazamiento de Colombia: -05:00.
pub const OFFSET_COLOMBIA: UtcOffset = match UtcOffset::from_hms(-5, 0, 0) {
    Ok(o) => o,
    Err(_) => UtcOffset::UTC,
};

/// Fecha y hora con desplazamiento fijo -05:00.
///
/// Se serializa en RFC 3339 (`2026-12-18T10:30:00-05:00`). Al deserializar
/// rechaza cualquier otro desplazamiento y cualquier fracción de segundo
/// ([`ErrorDominio::FraccionDeSegundo`], incluso `.000`); [`FechaHora::nueva`]
/// y [`FechaHora::desde_instante`], en cambio, truncan a segundos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FechaHora(OffsetDateTime);

impl FechaHora {
    /// Acepta solo fechas con desplazamiento -05:00.
    ///
    /// # Errors
    /// [`ErrorDominio::ZonaHorariaInvalida`] si el desplazamiento es otro.
    pub fn nueva(fecha: OffsetDateTime) -> Result<Self, ErrorDominio> {
        if fecha.offset() == OFFSET_COLOMBIA {
            Ok(Self(a_segundos(fecha)))
        } else {
            Err(ErrorDominio::ZonaHorariaInvalida)
        }
    }

    /// Convierte cualquier instante a la hora de Colombia.
    #[must_use]
    pub fn desde_instante(fecha: OffsetDateTime) -> Self {
        Self(a_segundos(fecha.to_offset(OFFSET_COLOMBIA)))
    }

    /// Instante subyacente (siempre con desplazamiento -05:00).
    #[must_use]
    pub const fn valor(self) -> OffsetDateTime {
        self.0
    }

    /// Fecha de emisión (`cbc:IssueDate`).
    #[must_use]
    pub fn fecha(self) -> time::Date {
        self.0.date()
    }

    /// Hora (`cbc:IssueTime`).
    #[must_use]
    pub fn hora(self) -> time::Time {
        self.0.time()
    }
}

/// Trunca a segundos: `cbc:IssueTime` y el CUFE usan `HH:MM:SS-05:00`.
fn a_segundos(fecha: OffsetDateTime) -> OffsetDateTime {
    // `replace_nanosecond(0)` no puede fallar; por si acaso se conserva el valor.
    fecha.replace_nanosecond(0).unwrap_or(fecha)
}

impl Serialize for FechaHora {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let texto = self.0.format(&Rfc3339).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&texto)
    }
}

impl<'de> Deserialize<'de> for FechaHora {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let texto = String::deserialize(d)?;
        let fecha = OffsetDateTime::parse(&texto, &Rfc3339).map_err(serde::de::Error::custom)?;
        // En RFC 3339 el único `.` posible es el de la fracción de segundo.
        if texto.contains('.') || fecha.nanosecond() != 0 {
            return Err(serde::de::Error::custom(ErrorDominio::FraccionDeSegundo));
        }
        Self::nueva(fecha).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn exige_menos_cinco() {
        assert!(FechaHora::nueva(datetime!(2026-12-18 10:30 -5)).is_ok());
        assert_eq!(
            FechaHora::nueva(datetime!(2026-12-18 10:30 UTC)),
            Err(ErrorDominio::ZonaHorariaInvalida)
        );
    }

    #[test]
    fn convierte_desde_utc() {
        let f = FechaHora::desde_instante(datetime!(2026-12-19 02:00 UTC));
        assert_eq!(f.valor().offset(), OFFSET_COLOMBIA);
        assert_eq!(f.fecha(), time::macros::date!(2026 - 12 - 18));
        assert_eq!(f.hora(), time::macros::time!(21:00));
    }

    #[test]
    fn trunca_a_segundos() {
        let f = FechaHora::nueva(datetime!(2026-12-18 10:30:15.987654321 -5)).unwrap();
        assert_eq!(f.hora(), time::macros::time!(10:30:15));
        assert_eq!(
            serde_json::to_string(&f).unwrap(),
            "\"2026-12-18T10:30:15-05:00\""
        );
        let g = FechaHora::desde_instante(datetime!(2026-12-19 02:00:00.5 UTC));
        assert_eq!(
            serde_json::to_string(&g).unwrap(),
            "\"2026-12-18T21:00:00-05:00\""
        );
    }

    #[test]
    fn deserializar_rechaza_fracciones_de_segundo() {
        for texto in [
            "\"2026-12-18T10:30:15.25-05:00\"",
            "\"2026-12-18T10:30:15.000-05:00\"",
            "\"2026-12-18T10:30:15.000000001-05:00\"",
        ] {
            let e = serde_json::from_str::<FechaHora>(texto).unwrap_err();
            assert!(
                e.to_string().contains("fracciones de segundo"),
                "{texto}: {e}"
            );
        }
        let f: FechaHora = serde_json::from_str("\"2026-12-18T10:30:15-05:00\"").unwrap();
        assert_eq!(f.hora(), time::macros::time!(10:30:15));
    }

    #[test]
    fn serde_rfc3339() {
        let f = FechaHora::nueva(datetime!(2026-12-18 10:30:00 -5)).unwrap();
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(json, "\"2026-12-18T10:30:00-05:00\"");
        let g: FechaHora = serde_json::from_str(&json).unwrap();
        assert_eq!(f, g);
        assert!(serde_json::from_str::<FechaHora>("\"2026-12-18T10:30:00Z\"").is_err());
    }
}
