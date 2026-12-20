//! Límite de tasa por cliente (token bucket), en aritmética entera.
//!
//! Una cubeta por llave (id del cliente autenticado o, para las peticiones
//! que no se autentican, la IP de origen con un límite más bajo contra
//! fuerza bruta). La tabla tiene un tope: al llegar a él se quitan las
//! cubetas llenas (inactivas) y, si aun así está llena, una llave **nueva**
//! se rechaza (falla cerrado; las llaves ya conocidas siguen funcionando).
//! Si el mutex se envenena, también falla cerrado.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// Milésimas de ficha por ficha.
const MIL: u64 = 1000;
/// Tope de cubetas por defecto.
const MAX_CUBETAS: usize = 10_000;

#[derive(Debug, Clone, Copy)]
struct Cubeta {
    milifichas: u64,
    ultima: Instant,
}

/// Limitador de tasa.
#[derive(Debug)]
pub struct LimitadorTasa {
    /// Fichas por segundo (= milifichas por milisegundo).
    por_segundo: u64,
    /// Capacidad en milifichas.
    capacidad: u64,
    max_cubetas: usize,
    cubetas: Mutex<HashMap<String, Cubeta>>,
}

impl LimitadorTasa {
    /// `por_segundo` peticiones sostenidas y ráfagas de hasta `rafaga`.
    #[must_use]
    pub fn nuevo(por_segundo: u32, rafaga: u32) -> Self {
        Self::con_tope(por_segundo, rafaga, MAX_CUBETAS)
    }

    /// Como [`LimitadorTasa::nuevo`] con a lo sumo `max_cubetas` llaves.
    #[must_use]
    pub fn con_tope(por_segundo: u32, rafaga: u32, max_cubetas: usize) -> Self {
        Self {
            por_segundo: u64::from(por_segundo.max(1)),
            capacidad: u64::from(rafaga.max(1)).saturating_mul(MIL),
            max_cubetas: max_cubetas.max(1),
            cubetas: Mutex::new(HashMap::new()),
        }
    }

    /// Llaves en la tabla.
    #[must_use]
    pub fn cubetas(&self) -> usize {
        self.cubetas.lock().map_or(0, |t| t.len())
    }

    /// Consume una ficha de `llave`. `Err(segundos)` si no hay: cuánto
    /// esperar antes de reintentar.
    ///
    /// # Errors
    /// Segundos de espera (al menos 1).
    pub fn permitir(&self, llave: &str) -> Result<(), u64> {
        self.permitir_en(llave, Instant::now())
    }

    fn permitir_en(&self, llave: &str, ahora: Instant) -> Result<(), u64> {
        let Ok(mut t) = self.cubetas.lock() else {
            // Falla cerrado.
            return Err(1);
        };
        if t.len() >= self.max_cubetas && !t.contains_key(llave) {
            let (cap, ps) = (self.capacidad, self.por_segundo);
            t.retain(|_, c| recargar(*c, ahora, cap, ps) < cap);
            if t.len() >= self.max_cubetas {
                return Err(1);
            }
        }
        let c = t.entry(llave.to_owned()).or_insert(Cubeta {
            milifichas: self.capacidad,
            ultima: ahora,
        });
        c.milifichas = recargar(*c, ahora, self.capacidad, self.por_segundo);
        c.ultima = ahora;
        if c.milifichas >= MIL {
            c.milifichas = c.milifichas.saturating_sub(MIL);
            Ok(())
        } else {
            let faltan = MIL.saturating_sub(c.milifichas);
            // ms = faltan / por_segundo; redondeo hacia arriba a segundos.
            let ms = faltan.div_ceil(self.por_segundo);
            Err(ms.div_ceil(1000).max(1))
        }
    }
}

fn recargar(c: Cubeta, ahora: Instant, capacidad: u64, por_segundo: u64) -> u64 {
    let ms =
        u64::try_from(ahora.saturating_duration_since(c.ultima).as_millis()).unwrap_or(u64::MAX);
    c.milifichas
        .saturating_add(ms.saturating_mul(por_segundo))
        .min(capacidad)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rafaga_y_recarga() {
        let l = LimitadorTasa::nuevo(2, 3);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.permitir_en("a", t0).is_ok());
        }
        assert_eq!(l.permitir_en("a", t0), Err(1));
        // Otra llave no se afecta.
        assert!(l.permitir_en("b", t0).is_ok());
        // 2 fichas/s: a los 500 ms hay una.
        assert!(l.permitir_en("a", t0 + Duration::from_millis(500)).is_ok());
        assert!(l.permitir_en("a", t0 + Duration::from_millis(500)).is_err());
        // Nunca más que la ráfaga.
        let t1 = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(l.permitir_en("a", t1).is_ok());
        }
        assert!(l.permitir_en("a", t1).is_err());
    }

    #[test]
    fn tope_de_cubetas_falla_cerrado() {
        let l = LimitadorTasa::con_tope(1, 5, 3);
        let t0 = Instant::now();
        for k in ["a", "b", "c"] {
            assert!(l.permitir_en(k, t0).is_ok());
        }
        // Ninguna cubeta está llena: la llave nueva se rechaza.
        assert_eq!(l.permitir_en("d", t0), Err(1));
        assert!(l.permitir_en("a", t0).is_ok());
        assert_eq!(l.cubetas(), 3);
        // Al recargarse, se podan y entra la nueva.
        assert!(l.permitir_en("d", t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn mutex_envenenado_falla_cerrado() {
        let l = std::sync::Arc::new(LimitadorTasa::nuevo(100, 100));
        let l2 = std::sync::Arc::clone(&l);
        let _ = std::thread::spawn(move || {
            let _g = l2.cubetas.lock().unwrap();
            panic!("envenenar");
        })
        .join();
        assert_eq!(l.permitir("x"), Err(1));
    }

    #[test]
    fn poda_cubetas_inactivas() {
        let l = LimitadorTasa::nuevo(1, 1);
        let t0 = Instant::now();
        for i in 0..MAX_CUBETAS {
            let _ = l.permitir_en(&format!("k{i}"), t0);
        }
        let _ = l.permitir_en("nueva", t0 + Duration::from_secs(10));
        let n = l.cubetas.lock().map(|t| t.len()).unwrap_or(0);
        assert!(n < 10, "quedaron {n}");
    }
}
