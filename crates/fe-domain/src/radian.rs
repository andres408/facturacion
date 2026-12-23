//! Eventos RADIAN de la factura electrónica de venta (anexo técnico 1.9,
//! §6.5, pág. 271-302, y reglas de lógica §8.5.1, pág. 598-600).
//!
//! | Código | Evento | Lo emite |
//! | --- | --- | --- |
//! | `030` | Acuse de recibo | adquirente |
//! | `031` | Reclamo | adquirente |
//! | `032` | Recibo del bien o prestación del servicio | adquirente |
//! | `033` | Aceptación expresa | adquirente |
//! | `034` | Aceptación tácita | emisor (facturador), la recibe la DIAN |
//!
//! [`validar_evento`] aplica, sobre el historial de eventos **vigentes**
//! (registrados o en curso, no los rechazados por la DIAN) de una factura,
//! las reglas de orden y plazo:
//!
//! - LGC01/LGC20: un solo evento de cada tipo por factura.
//! - LGC09: `032` exige `030`.
//! - LGC03: `031` exige `030` y `032`; LGC02: no después de una aceptación.
//! - LGC12/LGC13: `033` exige `032` y `030`; LGC04: no después de un
//!   reclamo; LGC07: no después de la tácita; LGC06: no pasados los días
//!   hábiles siguientes al `032`.
//! - `034` exige `032` (LGC14: solo pasados los días hábiles siguientes),
//!   LGC04 (no tras reclamo) y LGC05 (no tras la expresa).
//! - Tabla 8 (pág. 276): `033` y `034` excluyen `031`.
//! - Reclamo dentro de los tres días hábiles siguientes al recibo (§6.5.1.2,
//!   pág. 275).
//!
//! **Plazos** ([`Plazos`]): por defecto tres (3) días hábiles para la
//! aceptación expresa y el reclamo, y la tácita desde el cuarto (art. 773
//! del Código de Comercio, pág. 274-275 y 299-300). Se cuentan desde el día
//! **siguiente** a la fecha (hora de Colombia) del `032`; el plazo vence al
//! terminar el tercer día hábil. Días hábiles: lunes a viernes que no sean
//! festivos de Colombia (Ley 51 de 1983 y los móviles de Semana Santa,
//! calculados), más los festivos extra que se configuren
//! ([`Calendario::con_festivos`]) por si la ley cambia.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use time::{Date, Duration, Month, OffsetDateTime, Weekday};

use crate::fecha::OFFSET_COLOMBIA;

/// Tipo de evento RADIAN (`cac:Response/cbc:ResponseCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TipoEvento {
    /// `030`.
    #[serde(rename = "030")]
    Acuse,
    /// `031`.
    #[serde(rename = "031")]
    Reclamo,
    /// `032`.
    #[serde(rename = "032")]
    ReciboBien,
    /// `033`.
    #[serde(rename = "033")]
    AceptacionExpresa,
    /// `034`.
    #[serde(rename = "034")]
    AceptacionTacita,
}

impl TipoEvento {
    /// Todos, en orden de código.
    pub const TODOS: [Self; 5] = [
        Self::Acuse,
        Self::Reclamo,
        Self::ReciboBien,
        Self::AceptacionExpresa,
        Self::AceptacionTacita,
    ];

    /// Código DIAN.
    #[must_use]
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::Acuse => "030",
            Self::Reclamo => "031",
            Self::ReciboBien => "032",
            Self::AceptacionExpresa => "033",
            Self::AceptacionTacita => "034",
        }
    }

    /// Desde el código.
    #[must_use]
    pub fn desde_codigo(c: &str) -> Option<Self> {
        Self::TODOS.into_iter().find(|t| t.codigo() == c)
    }

    /// `cac:Response/cbc:Description` literal del anexo (pág. 291-301).
    #[must_use]
    pub const fn descripcion(self) -> &'static str {
        match self {
            Self::Acuse => "Acuse de recibo de Factura Electrónica de Venta",
            Self::Reclamo => "Reclamo de la Factura Electrónica de Venta",
            Self::ReciboBien => "Recibo del bien y/o prestación del servicio",
            Self::AceptacionExpresa => "Aceptación expresa",
            Self::AceptacionTacita => "Aceptación Tácita",
        }
    }

    /// `030` y `032` exigen `cac:IssuerParty/cac:Person` (AAH11-AAH19).
    #[must_use]
    pub const fn requiere_persona(self) -> bool {
        matches!(self, Self::Acuse | Self::ReciboBien)
    }

    /// `034` lo emite el facturador; los demás, el adquirente.
    #[must_use]
    pub const fn lo_emite_el_facturador(self) -> bool {
        matches!(self, Self::AceptacionTacita)
    }

    /// Aceptación (expresa o tácita).
    #[must_use]
    pub const fn es_aceptacion(self) -> bool {
        matches!(self, Self::AceptacionExpresa | Self::AceptacionTacita)
    }
}

impl fmt::Display for TipoEvento {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.codigo())
    }
}

/// Concepto del reclamo (`ResponseCode/@listID` y `@name`, tabla 13.3.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConceptoReclamo {
    /// `01`.
    #[serde(rename = "01")]
    DocumentoInconsistente,
    /// `02`.
    #[serde(rename = "02")]
    MercanciaNoEntregada,
    /// `03`.
    #[serde(rename = "03")]
    MercanciaParcial,
    /// `04`.
    #[serde(rename = "04")]
    ServicioNoPrestado,
}

impl ConceptoReclamo {
    /// Código (`@listID`).
    #[must_use]
    pub const fn codigo(self) -> &'static str {
        match self {
            Self::DocumentoInconsistente => "01",
            Self::MercanciaNoEntregada => "02",
            Self::MercanciaParcial => "03",
            Self::ServicioNoPrestado => "04",
        }
    }

    /// Nombre (`@name`), tabla 13.3.12 de la caja.
    #[must_use]
    pub const fn nombre(self) -> &'static str {
        match self {
            Self::DocumentoInconsistente => "Documento con inconsistencias",
            Self::MercanciaNoEntregada => "Mercancía no entregada",
            Self::MercanciaParcial => "Mercancía entregada parcialmente",
            Self::ServicioNoPrestado => "Servicio no prestado",
        }
    }

    /// Desde el código.
    #[must_use]
    pub fn desde_codigo(c: &str) -> Option<Self> {
        [
            Self::DocumentoInconsistente,
            Self::MercanciaNoEntregada,
            Self::MercanciaParcial,
            Self::ServicioNoPrestado,
        ]
        .into_iter()
        .find(|x| x.codigo() == c)
    }
}

/// Domingo de Pascua (algoritmo gregoriano anónimo, Meeus/Jones/Butcher).
#[must_use]
pub fn domingo_de_pascua(anio: i32) -> Option<Date> {
    let a = anio.rem_euclid(19);
    let b = anio.div_euclid(100);
    let c = anio.rem_euclid(100);
    let d = b / 4;
    let e = b % 4;
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15).rem_euclid(30);
    let i = c / 4;
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k).rem_euclid(7);
    let m = (a + 11 * h + 22 * l) / 451;
    let mes = (h + l - 7 * m + 114) / 31;
    let dia = (h + l - 7 * m + 114) % 31 + 1;
    let mes = Month::try_from(u8::try_from(mes).ok()?).ok()?;
    Date::from_calendar_date(anio, mes, u8::try_from(dia).ok()?).ok()
}

/// Lunes siguiente (o el mismo día si ya es lunes): Ley 51 de 1983.
fn al_lunes(d: Date) -> Date {
    let mut x = d;
    while x.weekday() != Weekday::Monday {
        x = x.next_day().unwrap_or(x);
    }
    x
}

/// Festivos nacionales de Colombia de un año (Ley 51 de 1983, Ley 35 de
/// 1939 y los de Semana Santa). Vacío si el año no es representable.
#[must_use]
pub fn festivos_colombia(anio: i32) -> BTreeSet<Date> {
    let mut s = BTreeSet::new();
    let fecha = |m: Month, d: u8| Date::from_calendar_date(anio, m, d).ok();
    for (m, d) in [
        (Month::January, 1),
        (Month::May, 1),
        (Month::July, 20),
        (Month::August, 7),
        (Month::December, 8),
        (Month::December, 25),
    ] {
        s.extend(fecha(m, d));
    }
    for (m, d) in [
        (Month::January, 6),
        (Month::March, 19),
        (Month::June, 29),
        (Month::August, 15),
        (Month::October, 12),
        (Month::November, 1),
        (Month::November, 11),
    ] {
        s.extend(fecha(m, d).map(al_lunes));
    }
    if let Some(p) = domingo_de_pascua(anio) {
        s.insert(p - Duration::days(3));
        s.insert(p - Duration::days(2));
        for dias in [39, 60, 68] {
            s.insert(al_lunes(p + Duration::days(dias)));
        }
    }
    s
}

/// Calendario de días hábiles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Calendario {
    extra: BTreeSet<Date>,
}

impl Calendario {
    /// Con festivos adicionales (p. ej. un decreto nuevo).
    #[must_use]
    pub fn con_festivos(extra: impl IntoIterator<Item = Date>) -> Self {
        Self {
            extra: extra.into_iter().collect(),
        }
    }

    /// Lunes a viernes, no festivo.
    #[must_use]
    pub fn es_habil(&self, d: Date) -> bool {
        !matches!(d.weekday(), Weekday::Saturday | Weekday::Sunday)
            && !self.extra.contains(&d)
            && !festivos_colombia(d.year()).contains(&d)
    }

    /// Instante (hora de Colombia) en que vence el plazo de `dias` días
    /// hábiles **siguientes** a la fecha de `desde`: las 00:00 del día
    /// calendario que sigue al último día hábil del plazo.
    #[must_use]
    pub fn fin_plazo(&self, desde: OffsetDateTime, dias: u8) -> OffsetDateTime {
        let mut d = desde.to_offset(OFFSET_COLOMBIA).date();
        let mut contados = 0u8;
        // Tope defensivo: no hay más de 30 días seguidos no hábiles.
        let mut vueltas = 0u32;
        while contados < dias && vueltas < 4000 {
            d = d.next_day().unwrap_or(d);
            if self.es_habil(d) {
                contados += 1;
            }
            vueltas += 1;
        }
        d.next_day()
            .unwrap_or(d)
            .midnight()
            .assume_offset(OFFSET_COLOMBIA)
    }
}

/// Plazos configurables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plazos {
    /// Días hábiles siguientes al `032` para la aceptación expresa (LGC06)
    /// y el reclamo (§6.5.1.2); tras ellos opera la tácita (LGC14).
    pub dias_habiles: u8,
    /// Calendario.
    pub calendario: Calendario,
}

impl Default for Plazos {
    fn default() -> Self {
        Self {
            dias_habiles: 3,
            calendario: Calendario::default(),
        }
    }
}

impl Plazos {
    /// Desde la configuración: días hábiles (`None`: 3) y festivos extra
    /// separados por comas (`AAAA-MM-DD,AAAA-MM-DD`).
    ///
    /// # Errors
    /// Mensaje si algún valor no es válido.
    pub fn desde_texto(dias: Option<&str>, festivos: Option<&str>) -> Result<Self, String> {
        let dias_habiles = match dias.map(str::trim).filter(|d| !d.is_empty()) {
            None => 3,
            Some(d) => match d.parse::<u8>() {
                Ok(n @ 1..=30) => n,
                _ => return Err("los días hábiles deben ser un entero entre 1 y 30".into()),
            },
        };
        let formato = time::macros::format_description!("[year]-[month]-[day]");
        let mut extra = Vec::new();
        for f in festivos
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty())
        {
            extra.push(Date::parse(f, &formato).map_err(|_| format!("festivo inválido: {f}"))?);
        }
        Ok(Self {
            dias_habiles,
            calendario: Calendario::con_festivos(extra),
        })
    }
}

/// Evento vigente de una factura.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventoRegistrado {
    /// Tipo.
    pub tipo: TipoEvento,
    /// Fecha y hora de emisión del evento (`IssueDate` + `IssueTime`).
    pub instante: OffsetDateTime,
}

/// Evento que viola una regla de orden o plazo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ErrorRadian {
    /// LGC01/LGC20.
    #[error("ya existe un evento {0} para la factura")]
    Duplicado(TipoEvento),
    /// Falta un evento previo (LGC03, LGC09, LGC12, LGC13, LGC14).
    #[error("el evento {nuevo} exige el evento {falta} previo")]
    FaltaPrevio {
        /// Evento pedido.
        nuevo: TipoEvento,
        /// Evento requerido.
        falta: TipoEvento,
    },
    /// Un evento previo lo excluye (LGC02, LGC04, LGC05, LGC07, tabla 8).
    #[error("el evento {nuevo} no procede después del evento {previo}")]
    Excluido {
        /// Evento pedido.
        nuevo: TipoEvento,
        /// Evento que lo excluye.
        previo: TipoEvento,
    },
    /// Plazo vencido (LGC06, reclamo §6.5.1.2).
    #[error("el plazo para el evento {0} venció")]
    PlazoVencido(TipoEvento),
    /// Aún no corre (LGC14).
    #[error("el evento {0} aún no procede: no han pasado los días hábiles")]
    PlazoNoCumplido(TipoEvento),
}

impl ErrorRadian {
    /// Regla del anexo (§8.5.1).
    #[must_use]
    pub const fn regla(&self) -> &'static str {
        match self {
            Self::Duplicado(_) => "LGC01",
            Self::FaltaPrevio { nuevo, falta } => match (nuevo, falta) {
                (TipoEvento::ReciboBien, _) => "LGC09",
                (TipoEvento::Reclamo, _) => "LGC03",
                (TipoEvento::AceptacionExpresa, TipoEvento::Acuse) => "LGC13",
                (TipoEvento::AceptacionExpresa, _) => "LGC12",
                _ => "LGC14",
            },
            Self::Excluido { nuevo, previo } => match (nuevo, previo) {
                (TipoEvento::Reclamo, _) => "LGC02",
                (_, TipoEvento::Reclamo) => "LGC04",
                (TipoEvento::AceptacionTacita, _) => "LGC05",
                _ => "LGC07",
            },
            Self::PlazoVencido(_) => "LGC06",
            Self::PlazoNoCumplido(_) => "LGC14",
        }
    }
}

fn buscar(h: &[EventoRegistrado], t: TipoEvento) -> Option<&EventoRegistrado> {
    h.iter().find(|e| e.tipo == t)
}

/// Fin del plazo de reclamo y aceptación expresa (y comienzo de la tácita)
/// si ya hay `032`.
#[must_use]
pub fn fin_plazo_aceptacion(h: &[EventoRegistrado], p: &Plazos) -> Option<OffsetDateTime> {
    buscar(h, TipoEvento::ReciboBien).map(|r| p.calendario.fin_plazo(r.instante, p.dias_habiles))
}

/// Valida que `nuevo`, emitido en `instante`, respete el orden y los
/// plazos frente al historial vigente.
///
/// # Errors
/// [`ErrorRadian`] con la regla incumplida.
pub fn validar_evento(
    h: &[EventoRegistrado],
    nuevo: TipoEvento,
    instante: OffsetDateTime,
    p: &Plazos,
) -> Result<(), ErrorRadian> {
    use TipoEvento as T;
    if buscar(h, nuevo).is_some() {
        return Err(ErrorRadian::Duplicado(nuevo));
    }
    let exige = |falta: T| {
        if buscar(h, falta).is_none() {
            Err(ErrorRadian::FaltaPrevio { nuevo, falta })
        } else {
            Ok(())
        }
    };
    let excluye = |previo: T| {
        if buscar(h, previo).is_some() {
            Err(ErrorRadian::Excluido { nuevo, previo })
        } else {
            Ok(())
        }
    };
    let fin = fin_plazo_aceptacion(h, p);
    match nuevo {
        T::Acuse => Ok(()),
        T::ReciboBien => exige(T::Acuse),
        T::Reclamo => {
            exige(T::Acuse)?;
            exige(T::ReciboBien)?;
            excluye(T::AceptacionExpresa)?;
            excluye(T::AceptacionTacita)?;
            match fin {
                Some(f) if instante >= f => Err(ErrorRadian::PlazoVencido(nuevo)),
                _ => Ok(()),
            }
        }
        T::AceptacionExpresa => {
            exige(T::Acuse)?;
            exige(T::ReciboBien)?;
            excluye(T::Reclamo)?;
            excluye(T::AceptacionTacita)?;
            match fin {
                Some(f) if instante >= f => Err(ErrorRadian::PlazoVencido(nuevo)),
                _ => Ok(()),
            }
        }
        T::AceptacionTacita => {
            exige(T::ReciboBien)?;
            excluye(T::Reclamo)?;
            excluye(T::AceptacionExpresa)?;
            match fin {
                Some(f) if instante < f => Err(ErrorRadian::PlazoNoCumplido(nuevo)),
                _ => Ok(()),
            }
        }
    }
}

/// Estado RADIAN resumido de una factura.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoRadian {
    /// Sin eventos.
    SinEventos,
    /// Con acuse (`030`).
    Acusada,
    /// Con recibo del bien (`032`).
    BienRecibido,
    /// Reclamada (`031`).
    Reclamada,
    /// Aceptada expresamente (`033`).
    AceptadaExpresa,
    /// Aceptada tácitamente (`034`).
    AceptadaTacita,
}

impl EstadoRadian {
    /// Texto.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SinEventos => "sin_eventos",
            Self::Acusada => "acusada",
            Self::BienRecibido => "bien_recibido",
            Self::Reclamada => "reclamada",
            Self::AceptadaExpresa => "aceptada_expresa",
            Self::AceptadaTacita => "aceptada_tacita",
        }
    }

    /// Desde el historial vigente.
    #[must_use]
    pub fn de(h: &[EventoRegistrado]) -> Self {
        let tiene = |t| buscar(h, t).is_some();
        if tiene(TipoEvento::AceptacionTacita) {
            Self::AceptadaTacita
        } else if tiene(TipoEvento::AceptacionExpresa) {
            Self::AceptadaExpresa
        } else if tiene(TipoEvento::Reclamo) {
            Self::Reclamada
        } else if tiene(TipoEvento::ReciboBien) {
            Self::BienRecibido
        } else if tiene(TipoEvento::Acuse) {
            Self::Acusada
        } else {
            Self::SinEventos
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    fn ev(tipo: TipoEvento, instante: OffsetDateTime) -> EventoRegistrado {
        EventoRegistrado { tipo, instante }
    }

    #[test]
    fn pascua_conocida() {
        assert_eq!(domingo_de_pascua(2024), Some(date!(2024 - 03 - 31)));
        assert_eq!(domingo_de_pascua(2026), Some(date!(2026 - 04 - 05)));
        assert_eq!(domingo_de_pascua(2027), Some(date!(2027 - 03 - 28)));
    }

    /// Calendario oficial de festivos de Colombia 2026 (18 días).
    #[test]
    fn festivos_2026() {
        let esperados = [
            date!(2026 - 01 - 01),
            date!(2026 - 01 - 12),
            date!(2026 - 03 - 23),
            date!(2026 - 04 - 02),
            date!(2026 - 04 - 03),
            date!(2026 - 05 - 01),
            date!(2026 - 05 - 18),
            date!(2026 - 06 - 08),
            date!(2026 - 06 - 15),
            date!(2026 - 06 - 29),
            date!(2026 - 07 - 20),
            date!(2026 - 08 - 07),
            date!(2026 - 08 - 17),
            date!(2026 - 10 - 12),
            date!(2026 - 11 - 02),
            date!(2026 - 11 - 16),
            date!(2026 - 12 - 08),
            date!(2026 - 12 - 25),
        ];
        let f = festivos_colombia(2026);
        assert_eq!(f.iter().copied().collect::<Vec<_>>(), esperados);
    }

    /// Calendario de festivos de Colombia 2027 (Ley 51 de 1983: los
    /// trasladables pasan al lunes siguiente; Pascua el 28 de marzo).
    #[test]
    fn festivos_2027() {
        let esperados = [
            date!(2027 - 01 - 01),
            date!(2027 - 01 - 11),
            date!(2027 - 03 - 22),
            date!(2027 - 03 - 25),
            date!(2027 - 03 - 26),
            date!(2027 - 05 - 01),
            date!(2027 - 05 - 10),
            date!(2027 - 05 - 31),
            date!(2027 - 06 - 07),
            date!(2027 - 07 - 05),
            date!(2027 - 07 - 20),
            date!(2027 - 08 - 07),
            date!(2027 - 08 - 16),
            date!(2027 - 10 - 18),
            date!(2027 - 11 - 01),
            date!(2027 - 11 - 15),
            date!(2027 - 12 - 08),
            date!(2027 - 12 - 25),
        ];
        let f = festivos_colombia(2027);
        assert_eq!(f.iter().copied().collect::<Vec<_>>(), esperados);
        // Plazo que cruza el cambio de año y Reyes: miércoles 30 dic 2026
        // → 31 dic, 4 ene (1 ene festivo, 2-3 fin de semana), 5 ene.
        let c = Calendario::default();
        assert_eq!(
            c.fin_plazo(datetime!(2026-12-30 10:00 -5), 3),
            datetime!(2027-01-06 00:00 -5)
        );
        // Jueves 7 ene 2027 → 8, 12 (11 Reyes trasladado), 13.
        assert_eq!(
            c.fin_plazo(datetime!(2027-01-07 10:00 -5), 3),
            datetime!(2027-01-14 00:00 -5)
        );
    }

    #[test]
    fn plazo_salta_fines_de_semana_y_festivos() {
        let c = Calendario::default();
        // Lunes 21 dic 2026: hábiles 22, 23, 24; el 25 es festivo.
        assert_eq!(
            c.fin_plazo(datetime!(2026-12-21 15:00 -5), 3),
            datetime!(2026-12-25 00:00 -5)
        );
        // Jueves 24: 28, 29, 30 (25 festivo, 26-27 fin de semana).
        assert_eq!(
            c.fin_plazo(datetime!(2026-12-24 23:59 -5), 3),
            datetime!(2026-12-31 00:00 -5)
        );
        // La fecha se toma en hora de Colombia: 03:00 UTC del 22 es el 21.
        assert_eq!(
            c.fin_plazo(datetime!(2026-12-22 03:00 UTC), 3),
            datetime!(2026-12-25 00:00 -5)
        );
        let extra = Calendario::con_festivos([date!(2026 - 12 - 23)]);
        assert_eq!(
            extra.fin_plazo(datetime!(2026-12-21 15:00 -5), 3),
            datetime!(2026-12-29 00:00 -5)
        );
    }

    #[test]
    fn orden_de_los_eventos() {
        use TipoEvento as T;
        let p = Plazos::default();
        let t0 = datetime!(2026-12-21 10:00 -5);
        assert_eq!(validar_evento(&[], T::Acuse, t0, &p), Ok(()));
        let e = validar_evento(&[], T::ReciboBien, t0, &p).unwrap_err();
        assert_eq!(e.regla(), "LGC09");
        let e = validar_evento(&[], T::Reclamo, t0, &p).unwrap_err();
        assert_eq!(e.regla(), "LGC03");
        let a = [ev(T::Acuse, t0)];
        assert_eq!(
            validar_evento(&a, T::Acuse, t0, &p).unwrap_err().regla(),
            "LGC01"
        );
        assert_eq!(validar_evento(&a, T::ReciboBien, t0, &p), Ok(()));
        let e = validar_evento(&a, T::AceptacionExpresa, t0, &p).unwrap_err();
        assert_eq!(e.regla(), "LGC12");
        let ab = [ev(T::Acuse, t0), ev(T::ReciboBien, t0)];
        assert_eq!(validar_evento(&ab, T::AceptacionExpresa, t0, &p), Ok(()));
        assert_eq!(validar_evento(&ab, T::Reclamo, t0, &p), Ok(()));
        // Tácita: antes del plazo no; desde el 25 sí.
        let e = validar_evento(
            &ab,
            T::AceptacionTacita,
            datetime!(2026-12-24 23:59:59 -5),
            &p,
        )
        .unwrap_err();
        assert_eq!(e.regla(), "LGC14");
        assert_eq!(
            validar_evento(&ab, T::AceptacionTacita, datetime!(2026-12-25 00:00 -5), &p),
            Ok(())
        );
        // Expresa y reclamo vencidos.
        let tarde = datetime!(2026-12-28 09:00 -5);
        assert_eq!(
            validar_evento(&ab, T::AceptacionExpresa, tarde, &p).unwrap_err(),
            ErrorRadian::PlazoVencido(T::AceptacionExpresa)
        );
        assert!(validar_evento(&ab, T::Reclamo, tarde, &p).is_err());
        // Exclusiones.
        let abc = [
            ev(T::Acuse, t0),
            ev(T::ReciboBien, t0),
            ev(T::AceptacionExpresa, t0),
        ];
        assert_eq!(
            validar_evento(&abc, T::Reclamo, t0, &p)
                .unwrap_err()
                .regla(),
            "LGC02"
        );
        assert_eq!(
            validar_evento(&abc, T::AceptacionTacita, tarde, &p)
                .unwrap_err()
                .regla(),
            "LGC05"
        );
        let abr = [ev(T::Acuse, t0), ev(T::ReciboBien, t0), ev(T::Reclamo, t0)];
        assert_eq!(
            validar_evento(&abr, T::AceptacionExpresa, t0, &p)
                .unwrap_err()
                .regla(),
            "LGC04"
        );
        assert_eq!(
            validar_evento(&abr, T::AceptacionTacita, tarde, &p)
                .unwrap_err()
                .regla(),
            "LGC04"
        );
        let abt = [
            ev(T::Acuse, t0),
            ev(T::ReciboBien, t0),
            ev(T::AceptacionTacita, tarde),
        ];
        assert_eq!(
            validar_evento(&abt, T::AceptacionExpresa, t0, &p)
                .unwrap_err()
                .regla(),
            "LGC07"
        );
        assert_eq!(EstadoRadian::de(&abt), EstadoRadian::AceptadaTacita);
        assert_eq!(EstadoRadian::de(&abr), EstadoRadian::Reclamada);
        assert_eq!(EstadoRadian::de(&[]), EstadoRadian::SinEventos);
    }

    #[test]
    fn plazos_desde_texto() {
        assert_eq!(Plazos::desde_texto(None, None), Ok(Plazos::default()));
        let p = Plazos::desde_texto(Some("5"), Some("2026-12-23, 2026-12-24")).unwrap();
        assert_eq!(p.dias_habiles, 5);
        assert!(!p.calendario.es_habil(date!(2026 - 12 - 23)));
        assert!(Plazos::desde_texto(Some("0"), None).is_err());
        assert!(Plazos::desde_texto(None, Some("23/12/2026")).is_err());
    }

    #[test]
    fn codigos() {
        for t in TipoEvento::TODOS {
            assert_eq!(TipoEvento::desde_codigo(t.codigo()), Some(t));
        }
        assert_eq!(TipoEvento::desde_codigo("035"), None);
        assert_eq!(
            ConceptoReclamo::desde_codigo("02").map(ConceptoReclamo::nombre),
            Some("Mercancía no entregada")
        );
        assert_eq!(
            serde_json::to_string(&TipoEvento::ReciboBien).unwrap_or_default(),
            "\"032\""
        );
    }

    proptest::proptest! {
        /// El plazo siempre termina después del día del recibo, cae a
        /// medianoche y el día anterior es hábil.
        #[test]
        fn plazo_bien_formado(dias in 0i64..3650, dias_habiles in 1u8..10) {
            let desde = datetime!(2025-01-01 12:00 -5) + Duration::days(dias);
            let c = Calendario::default();
            let fin = c.fin_plazo(desde, dias_habiles);
            proptest::prop_assert!(fin > desde);
            proptest::prop_assert_eq!(fin.time(), time::Time::MIDNIGHT);
            let ultimo = fin.date().previous_day().unwrap();
            proptest::prop_assert!(c.es_habil(ultimo));
            let habiles = (1..(fin.date() - desde.date()).whole_days())
                .filter(|i| c.es_habil(desde.date() + Duration::days(*i)))
                .count();
            proptest::prop_assert_eq!(habiles, usize::from(dias_habiles));
        }
    }
}
