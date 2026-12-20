//! Reintentos con backoff exponencial y jitter, y circuit breaker.
//!
//! Solo aritmética entera (sin `f64`). El reloj es el de `tokio`
//! (`tokio::time::Instant`), así que las pruebas pueden pausarlo.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// Política de reintentos ante errores **transitorios**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoliticaReintentos {
    /// Intentos en total (incluido el primero); 1 = sin reintentos.
    pub max_intentos: u32,
    /// Espera base del primer reintento.
    pub base: Duration,
    /// Espera máxima de un reintento.
    pub maximo: Duration,
}

impl Default for PoliticaReintentos {
    fn default() -> Self {
        Self {
            max_intentos: 4,
            base: Duration::from_millis(500),
            maximo: Duration::from_secs(30),
        }
    }
}

impl PoliticaReintentos {
    /// Tope exponencial del reintento `n` (1 = primer reintento):
    /// `min(maximo, base * 2^(n-1))`.
    #[must_use]
    pub fn tope(&self, n: u32) -> Duration {
        let exp = n.saturating_sub(1).min(31);
        let factor = 1u32 << exp;
        self.base
            .checked_mul(factor)
            .unwrap_or(self.maximo)
            .min(self.maximo)
    }

    /// Espera antes del reintento `n` con *equal jitter*: la mitad del tope
    /// fija y la otra mitad aleatoria (`azar` uniforme en `u64`). Siempre
    /// está en `[tope/2, tope]`.
    #[must_use]
    pub fn espera(&self, n: u32, azar: u64) -> Duration {
        let tope = u64::try_from(self.tope(n).as_millis()).unwrap_or(u64::MAX);
        let mitad = tope / 2;
        let rango = tope.saturating_sub(mitad).saturating_add(1);
        Duration::from_millis(mitad.saturating_add(azar % rango))
    }
}

/// Número aleatorio del generador del sistema (aws-lc-rs).
pub(crate) fn azar() -> u64 {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut b = [0u8; 8];
    // Si el generador falla, sin jitter (no es una operación de seguridad).
    let _ = aws_lc_rs::rand::SystemRandom::new().fill(&mut b);
    u64::from_le_bytes(b)
}

/// Configuración del circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigCircuito {
    /// Fallos transitorios seguidos que abren el circuito.
    pub umbral: u32,
    /// Tiempo abierto antes de dejar pasar una solicitud de prueba.
    pub enfriamiento: Duration,
}

impl Default for ConfigCircuito {
    fn default() -> Self {
        Self {
            umbral: 5,
            enfriamiento: Duration::from_secs(30),
        }
    }
}

/// Estado del circuito.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoCircuito {
    /// Pasan todas las solicitudes.
    Cerrado,
    /// No pasa ninguna hasta el instante dado.
    Abierto,
    /// Pasa una sola solicitud de prueba.
    SemiAbierto,
}

#[derive(Debug)]
struct Interno {
    estado: EstadoCircuito,
    fallos: u32,
    abierto_hasta: Option<Instant>,
    prueba_en_curso: bool,
}

/// Circuit breaker ante errores transitorios seguidos (5xx, timeouts,
/// conexión). Un rechazo de validación o un SOAP Fault cuentan como
/// respuesta del servicio (cierran el circuito).
#[derive(Debug)]
pub struct CircuitBreaker {
    config: ConfigCircuito,
    interno: Mutex<Interno>,
}

impl CircuitBreaker {
    /// Circuito cerrado.
    #[must_use]
    pub fn nuevo(config: ConfigCircuito) -> Self {
        Self {
            config,
            interno: Mutex::new(Interno {
                estado: EstadoCircuito::Cerrado,
                fallos: 0,
                abierto_hasta: None,
                prueba_en_curso: false,
            }),
        }
    }

    fn con<R>(&self, f: impl FnOnce(&mut Interno) -> R) -> R {
        let mut g = self
            .interno
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    /// Estado actual (pasa a semiabierto si terminó el enfriamiento).
    #[must_use]
    pub fn estado(&self) -> EstadoCircuito {
        self.con(|i| {
            if i.estado == EstadoCircuito::Abierto
                && i.abierto_hasta.is_some_and(|t| Instant::now() >= t)
            {
                i.estado = EstadoCircuito::SemiAbierto;
                i.prueba_en_curso = false;
            }
            i.estado
        })
    }

    /// Permiso para una solicitud, o `None` si el circuito está abierto. En
    /// semiabierto deja pasar solo una (la prueba).
    ///
    /// El resultado se informa con [`Permiso::exito`] o [`Permiso::fallo`].
    /// Si el permiso se suelta sin informar (p. ej. el future se canceló
    /// por un timeout del llamador), cuenta como **fallo**: así una prueba
    /// cancelada en semiabierto no deja el circuito trabado.
    #[must_use]
    pub fn permitir(&self) -> Option<Permiso<'_>> {
        let estado = self.estado();
        let ok = self.con(|i| match estado {
            EstadoCircuito::Cerrado => true,
            EstadoCircuito::Abierto => false,
            EstadoCircuito::SemiAbierto => {
                if i.prueba_en_curso {
                    false
                } else {
                    i.prueba_en_curso = true;
                    true
                }
            }
        });
        // `if` y no `then_some`: un permiso creado y soltado sin uso
        // contaría como fallo.
        if ok {
            Some(Permiso {
                circuito: self,
                resuelto: false,
            })
        } else {
            None
        }
    }

    /// El servicio respondió: cierra el circuito.
    fn exito(&self) {
        self.con(|i| {
            i.estado = EstadoCircuito::Cerrado;
            i.fallos = 0;
            i.abierto_hasta = None;
            i.prueba_en_curso = false;
        });
    }

    /// Fallo transitorio: abre el circuito al llegar al umbral, o de nuevo
    /// si falla la prueba en semiabierto.
    fn fallo(&self) {
        let enfriamiento = self.config.enfriamiento;
        let umbral = self.config.umbral.max(1);
        self.con(|i| {
            i.fallos = i.fallos.saturating_add(1);
            if i.estado == EstadoCircuito::SemiAbierto || i.fallos >= umbral {
                i.estado = EstadoCircuito::Abierto;
                i.abierto_hasta = Some(Instant::now() + enfriamiento);
            }
            i.prueba_en_curso = false;
        });
    }
}

/// Permiso del circuito para una solicitud (guarda RAII).
#[derive(Debug)]
#[must_use = "informar exito() o fallo(); soltarlo sin informar cuenta como fallo"]
pub struct Permiso<'a> {
    circuito: &'a CircuitBreaker,
    resuelto: bool,
}

impl Permiso<'_> {
    /// El servicio respondió (incluye rechazos y SOAP Fault).
    pub fn exito(mut self) {
        self.resuelto = true;
        self.circuito.exito();
    }

    /// Fallo transitorio (conexión, timeout, 5xx).
    pub fn fallo(mut self) {
        self.resuelto = true;
        self.circuito.fallo();
    }
}

impl Drop for Permiso<'_> {
    fn drop(&mut self) {
        if !self.resuelto {
            self.circuito.fallo();
        }
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn tope_exponencial_con_maximo() {
        let p = PoliticaReintentos {
            max_intentos: 10,
            base: Duration::from_millis(100),
            maximo: Duration::from_secs(1),
        };
        assert_eq!(p.tope(1), Duration::from_millis(100));
        assert_eq!(p.tope(2), Duration::from_millis(200));
        assert_eq!(p.tope(4), Duration::from_millis(800));
        assert_eq!(p.tope(5), Duration::from_secs(1));
        assert_eq!(p.tope(60), Duration::from_secs(1));
        // Jitter en los extremos.
        assert_eq!(p.espera(3, 0), Duration::from_millis(200));
        assert_eq!(p.espera(3, 200), Duration::from_millis(400));
    }

    proptest! {
        #[test]
        fn espera_dentro_del_rango(n in 1u32..40, azar_ in any::<u64>(), base in 1u64..5_000) {
            let p = PoliticaReintentos {
                max_intentos: 10,
                base: Duration::from_millis(base),
                maximo: Duration::from_secs(60),
            };
            let tope = p.tope(n);
            let e = p.espera(n, azar_);
            prop_assert!(e <= tope);
            prop_assert!(e >= tope / 2);
            prop_assert!(tope <= p.maximo);
        }
    }

    #[test]
    fn el_azar_varia() {
        let v: std::collections::BTreeSet<u64> = (0..8).map(|_| azar()).collect();
        assert!(v.len() > 1);
    }

    #[tokio::test(start_paused = true)]
    async fn circuito_abre_enfria_y_cierra() {
        let c = CircuitBreaker::nuevo(ConfigCircuito {
            umbral: 3,
            enfriamiento: Duration::from_secs(10),
        });
        let fallo = |c: &CircuitBreaker| c.permitir().map(Permiso::fallo).is_some();
        assert!(fallo(&c));
        assert!(fallo(&c));
        assert_eq!(c.estado(), EstadoCircuito::Cerrado);
        // Un éxito reinicia la cuenta.
        if let Some(p) = c.permitir() {
            p.exito();
        }
        assert!(fallo(&c) && fallo(&c));
        assert_eq!(c.estado(), EstadoCircuito::Cerrado);
        assert!(fallo(&c));
        assert_eq!(c.estado(), EstadoCircuito::Abierto);
        assert!(c.permitir().is_none());
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(c.permitir().is_none());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(c.estado(), EstadoCircuito::SemiAbierto);
        // Una sola prueba.
        let prueba = c.permitir();
        assert!(prueba.is_some());
        assert!(c.permitir().is_none());
        // Falla la prueba: abierto otra vez.
        if let Some(p) = prueba {
            p.fallo();
        }
        assert_eq!(c.estado(), EstadoCircuito::Abierto);
        tokio::time::advance(Duration::from_secs(11)).await;
        c.permitir().expect("prueba").exito();
        assert_eq!(c.estado(), EstadoCircuito::Cerrado);
        let a = c.permitir();
        let b = c.permitir();
        assert!(a.is_some() && b.is_some());
        a.expect("a").exito();
        b.expect("b").exito();
    }

    /// Una prueba en semiabierto cancelada (future soltado por un
    /// `timeout`) cuenta como fallo y libera la prueba: tras el
    /// enfriamiento el circuito vuelve a probar y se cierra.
    #[tokio::test(start_paused = true)]
    async fn prueba_cancelada_no_traba_el_circuito() {
        let c = CircuitBreaker::nuevo(ConfigCircuito {
            umbral: 1,
            enfriamiento: Duration::from_secs(10),
        });
        c.permitir().expect("cerrado").fallo();
        assert_eq!(c.estado(), EstadoCircuito::Abierto);
        tokio::time::advance(Duration::from_secs(11)).await;
        let r = tokio::time::timeout(Duration::from_secs(1), async {
            let _permiso = c.permitir().expect("prueba");
            std::future::pending::<()>().await;
        })
        .await;
        assert!(r.is_err(), "la prueba se canceló");
        assert_eq!(c.estado(), EstadoCircuito::Abierto, "cancelada = fallo");
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(c.estado(), EstadoCircuito::SemiAbierto);
        c.permitir().expect("vuelve a probar").exito();
        assert_eq!(c.estado(), EstadoCircuito::Cerrado);
    }
}
