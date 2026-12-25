//! Métricas Prometheus del worker (formato de texto 0.0.4) y latido.
//!
//! - `fe_worker_eventos_total{evento,resultado}`: eventos del outbox
//!   procesados (`completado`, `reintento`, `fallido`, `lease_perdido`).
//! - `fe_worker_dian_latencia_segundos{metodo}`: histograma de las llamadas
//!   a la DIAN.
//! - `fe_worker_smtp_latencia_segundos`: histograma del envío de correo.
//! - `fe_worker_dian_respuestas_total{estado}`: aceptado, rechazado,
//!   incierto.
//! - `fe_worker_correos_total{resultado}`: enviado, error, sin_correo.
//! - `fe_outbox_pendientes`, `fe_outbox_antiguedad_segundos`: backlog del
//!   outbox (leído de la base en cada scrape).
//! - `fe_outbox_fallidos{evento}`: eventos fallidos (agotaron intentos o
//!   error no reintentable), leído de la base: alarma si es mayor que 0.
//!
//! - Contingencia tipo 03 (Fase 6B; valores del último barrido del worker,
//!   `FE_WORKER_CONTINGENCIA_SECS`): `fe_contingencia_periodos_abiertos`,
//!   `fe_contingencia_documentos{estado}` con `retenido` (periodo aún
//!   abierto), `en_plazo`, `por_vencer` (en plazo, a menos de
//!   `FE_CONTINGENCIA_AVISO_HORAS` del límite) y `vencido` (pasaron las 48 h
//!   sin validación: incumplimiento, alarma crítica) y `rechazado` (la DIAN
//!   rechazó la transcripción y no se ha corregido: alarma crítica; también
//!   cuenta en el plazo), `fe_contingencia_rechazos_total` (no baja al
//!   corregirlas) y
//!   `fe_contingencia_proximo_limite_segundos` (segundos hasta el límite más
//!   cercano; negativo si ya venció). Reglas de alerta en
//!   `deploy/prometheus/alertas.yml`.
//!
//! - Subida diferida del XML firmado ([`crate::subidas`]):
//!   `fe_worker_subidas_total{resultado}` (`subido`, `error`,
//!   `hash_distinto`, `objeto_distinto`) y, de la última conciliación,
//!   `fe_artefactos_pendientes_subir`, `fe_artefactos_subida_atrasados`
//!   (alarma si es mayor que 0) y `fe_artefactos_subida_antiguedad_segundos`.
//!
//! - Numeración, leída de la base en cada scrape
//!   ([`fe_store::admin::RangosPorRenovar`]): `fe_rangos_por_agotarse` y
//!   `fe_rangos_por_vencer`.
//!
//! Sin identificadores, CUFE ni datos personales en las etiquetas.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

const BUCKETS_US: [u64; 12] = [
    10_000,
    50_000,
    100_000,
    250_000,
    500_000,
    1_000_000,
    2_500_000,
    5_000_000,
    10_000_000,
    30_000_000,
    60_000_000,
    120_000_000,
];

#[derive(Debug, Default, Clone)]
struct Histograma {
    cubetas: [u64; BUCKETS_US.len()],
    suma_us: u64,
    cuenta: u64,
}

impl Histograma {
    fn observar(&mut self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        for (i, b) in BUCKETS_US.iter().enumerate() {
            if us <= *b
                && let Some(c) = self.cubetas.get_mut(i)
            {
                *c = c.saturating_add(1);
            }
        }
        self.suma_us = self.suma_us.saturating_add(us);
        self.cuenta = self.cuenta.saturating_add(1);
    }

    fn escribir(&self, s: &mut String, nombre: &str, etiquetas: &str) {
        let sep = if etiquetas.is_empty() { "" } else { "," };
        for (b, c) in BUCKETS_US.iter().zip(self.cubetas.iter()) {
            let _ = writeln!(
                s,
                "{nombre}_bucket{{{etiquetas}{sep}le=\"{}\"}} {c}",
                segundos(*b)
            );
        }
        let _ = writeln!(
            s,
            "{nombre}_bucket{{{etiquetas}{sep}le=\"+Inf\"}} {}",
            self.cuenta
        );
        let llaves = if etiquetas.is_empty() {
            String::new()
        } else {
            format!("{{{etiquetas}}}")
        };
        let _ = writeln!(s, "{nombre}_sum{llaves} {}", segundos(self.suma_us));
        let _ = writeln!(s, "{nombre}_count{llaves} {}", self.cuenta);
    }
}

fn segundos(us: u64) -> String {
    format!("{}.{:06}", us / 1_000_000, us % 1_000_000)
}

#[derive(Debug, Default)]
struct Interno {
    eventos: BTreeMap<(&'static str, &'static str), u64>,
    dian: BTreeMap<&'static str, Histograma>,
    respuestas: BTreeMap<&'static str, u64>,
    correos: BTreeMap<&'static str, u64>,
    smtp: Histograma,
    contingencia: Option<(fe_store::contingencia::ResumenContingencia, Option<i64>)>,
    subidas: BTreeMap<&'static str, u64>,
    resumen_subidas: Option<fe_store::subidas::ResumenSubidas>,
}

/// Registro de métricas del proceso.
#[derive(Debug, Default)]
pub struct Metricas {
    interno: Mutex<Interno>,
    latido: AtomicI64,
}

impl Metricas {
    fn con<R>(&self, f: impl FnOnce(&mut Interno) -> R) -> R {
        let mut g = self
            .interno
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g)
    }

    /// Un evento terminó con `resultado`.
    pub fn evento(&self, evento: &'static str, resultado: &'static str) {
        self.con(|i| {
            let c = i.eventos.entry((evento, resultado)).or_default();
            *c = c.saturating_add(1);
        });
    }

    /// Latencia de una llamada a la DIAN.
    pub fn latencia_dian(&self, metodo: &'static str, d: Duration) {
        self.con(|i| i.dian.entry(metodo).or_default().observar(d));
    }

    /// Respuesta de la DIAN (`aceptado`, `rechazado`, `incierto`).
    pub fn respuesta_dian(&self, estado: &'static str) {
        self.con(|i| {
            let c = i.respuestas.entry(estado).or_default();
            *c = c.saturating_add(1);
        });
    }

    /// Latencia del envío SMTP.
    pub fn latencia_smtp(&self, d: Duration) {
        self.con(|i| i.smtp.observar(d));
    }

    /// Resultado de una entrega.
    pub fn correo(&self, resultado: &'static str) {
        self.con(|i| {
            let c = i.correos.entry(resultado).or_default();
            *c = c.saturating_add(1);
        });
    }

    /// Resultado del último barrido de contingencia (`proximo_limite` ya
    /// convertido a segundos desde ahora).
    pub fn contingencia(&self, r: fe_store::contingencia::ResumenContingencia) {
        let restante = r
            .proximo_limite
            .map(|l| (l - time::OffsetDateTime::now_utc()).whole_seconds());
        self.con(|i| i.contingencia = Some((r, restante)));
    }

    /// Resultado de una subida diferida al almacén.
    pub fn subida(&self, resultado: &'static str) {
        self.con(|i| {
            let c = i.subidas.entry(resultado).or_default();
            *c = c.saturating_add(1);
        });
    }

    /// Última conciliación de las subidas pendientes.
    pub fn resumen_subidas(&self, r: fe_store::subidas::ResumenSubidas) {
        self.con(|i| i.resumen_subidas = Some(r));
    }

    /// Conteo de subidas con ese resultado (pruebas).
    #[must_use]
    pub fn conteo_subidas(&self, resultado: &str) -> u64 {
        self.con(|i| {
            i.subidas
                .iter()
                .filter(|(r, _)| **r == resultado)
                .map(|(_, c)| *c)
                .sum()
        })
    }

    /// Conteo de eventos con ese resultado (pruebas).
    #[must_use]
    pub fn conteo_eventos(&self, resultado: &str) -> u64 {
        self.con(|i| {
            i.eventos
                .iter()
                .filter(|((_, r), _)| *r == resultado)
                .map(|(_, c)| *c)
                .sum()
        })
    }

    /// Registra que el bucle sigue vivo.
    pub fn latir(&self) {
        self.latido.store(ahora_seg(), Ordering::Relaxed);
    }

    /// `true` si el bucle latió hace menos de `maximo`.
    #[must_use]
    pub fn vivo(&self, maximo: Duration) -> bool {
        let l = self.latido.load(Ordering::Relaxed);
        let max = i64::try_from(maximo.as_secs()).unwrap_or(i64::MAX);
        l > 0 && ahora_seg().saturating_sub(l) <= max
    }

    /// Texto Prometheus; `backlog` = (pendientes, antigüedad en segundos);
    /// `fallidos` = eventos fallidos por evento (de la base).
    #[must_use]
    pub fn texto(
        &self,
        backlog: Option<(i64, f64)>,
        fallidos: Option<&[(&'static str, i64)]>,
    ) -> String {
        let mut s = String::with_capacity(4096);
        self.con(|i| {
            s.push_str("# HELP fe_worker_eventos_total Eventos del outbox procesados.\n# TYPE fe_worker_eventos_total counter\n");
            for ((e, r), c) in &i.eventos {
                let _ = writeln!(
                    s,
                    "fe_worker_eventos_total{{evento=\"{e}\",resultado=\"{r}\"}} {c}"
                );
            }
            s.push_str("# HELP fe_worker_dian_latencia_segundos Latencia de las llamadas a la DIAN.\n# TYPE fe_worker_dian_latencia_segundos histogram\n");
            for (m, h) in &i.dian {
                h.escribir(
                    &mut s,
                    "fe_worker_dian_latencia_segundos",
                    &format!("metodo=\"{m}\""),
                );
            }
            s.push_str("# HELP fe_worker_dian_respuestas_total Resultado de los envíos a la DIAN.\n# TYPE fe_worker_dian_respuestas_total counter\n");
            for (e, c) in &i.respuestas {
                let _ = writeln!(s, "fe_worker_dian_respuestas_total{{estado=\"{e}\"}} {c}");
            }
            s.push_str("# HELP fe_worker_smtp_latencia_segundos Latencia del envío de correo.\n# TYPE fe_worker_smtp_latencia_segundos histogram\n");
            i.smtp
                .escribir(&mut s, "fe_worker_smtp_latencia_segundos", "");
            s.push_str("# HELP fe_worker_correos_total Entregas al adquirente.\n# TYPE fe_worker_correos_total counter\n");
            for (r, c) in &i.correos {
                let _ = writeln!(s, "fe_worker_correos_total{{resultado=\"{r}\"}} {c}");
            }
            s.push_str("# HELP fe_worker_subidas_total Subidas diferidas del XML firmado al almacén.\n# TYPE fe_worker_subidas_total counter\n");
            for (r, c) in &i.subidas {
                let _ = writeln!(s, "fe_worker_subidas_total{{resultado=\"{r}\"}} {c}");
            }
            if let Some(r) = &i.resumen_subidas {
                let _ = writeln!(
                    s,
                    "# HELP fe_artefactos_pendientes_subir XML firmados guardados en la base y aún no subidos al almacén.\n# TYPE fe_artefactos_pendientes_subir gauge\nfe_artefactos_pendientes_subir {}",
                    r.pendientes
                );
                let _ = writeln!(
                    s,
                    "# HELP fe_artefactos_subida_atrasados Pendientes de subir por más de FE_WORKER_SUBIDA_ATRASO_MIN (alarma).\n# TYPE fe_artefactos_subida_atrasados gauge\nfe_artefactos_subida_atrasados {}",
                    r.atrasados
                );
                let _ = writeln!(
                    s,
                    "# HELP fe_artefactos_subida_antiguedad_segundos Antigüedad del pendiente de subir más viejo.\n# TYPE fe_artefactos_subida_antiguedad_segundos gauge\nfe_artefactos_subida_antiguedad_segundos {}",
                    r.antiguedad_segundos
                );
            }
            if let Some((r, restante)) = &i.contingencia {
                let _ = writeln!(
                    s,
                    "# HELP fe_contingencia_periodos_abiertos Emisores con un periodo de contingencia tipo 03 abierto.\n# TYPE fe_contingencia_periodos_abiertos gauge\nfe_contingencia_periodos_abiertos {}",
                    r.periodos_abiertos
                );
                s.push_str("# HELP fe_contingencia_documentos Documentos de contingencia sin validar por la DIAN.\n# TYPE fe_contingencia_documentos gauge\n");
                for (e, n) in [
                    ("retenido", r.retenidos),
                    ("en_plazo", r.en_plazo),
                    ("por_vencer", r.por_vencer),
                    ("vencido", r.vencidos),
                    ("rechazado", r.rechazados),
                ] {
                    let _ = writeln!(s, "fe_contingencia_documentos{{estado=\"{e}\"}} {n}");
                }
                let _ = writeln!(
                    s,
                    "# HELP fe_contingencia_rechazos_total Rechazos de la DIAN a documentos de contingencia, corregidos o no.\n# TYPE fe_contingencia_rechazos_total counter\nfe_contingencia_rechazos_total {}",
                    r.rechazos
                );
                if let Some(seg) = restante {
                    let _ = writeln!(
                        s,
                        "# HELP fe_contingencia_proximo_limite_segundos Segundos hasta el límite legal de transmisión más cercano (negativo: vencido).\n# TYPE fe_contingencia_proximo_limite_segundos gauge\nfe_contingencia_proximo_limite_segundos {seg}"
                    );
                }
            }
        });
        if let Some((n, edad)) = backlog {
            let _ = writeln!(
                s,
                "# HELP fe_outbox_pendientes Eventos pendientes del outbox.\n# TYPE fe_outbox_pendientes gauge\nfe_outbox_pendientes {n}"
            );
            let _ = writeln!(
                s,
                "# HELP fe_outbox_antiguedad_segundos Antigüedad del evento pendiente más viejo.\n# TYPE fe_outbox_antiguedad_segundos gauge\nfe_outbox_antiguedad_segundos {edad}"
            );
        }
        if let Some(f) = fallidos {
            s.push_str("# HELP fe_outbox_fallidos Eventos del outbox fallidos (requieren reencolar).\n# TYPE fe_outbox_fallidos gauge\n");
            // Siempre una serie por evento (0 incluido) para que la alarma
            // no dependa de que exista la serie. Si `/metrics` no puede leer
            // la base, la serie desaparece: la alarma debe incluir también
            // `absent(fe_outbox_fallidos)` (ver README).
            for e in fe_store::EventoOutbox::TODOS.map(fe_store::EventoOutbox::as_str) {
                let n = f.iter().find(|(x, _)| *x == e).map_or(0, |(_, n)| *n);
                let _ = writeln!(s, "fe_outbox_fallidos{{evento=\"{e}\"}} {n}");
            }
        }
        s
    }
}

/// Series de numeración por renovar, en formato Prometheus.
#[must_use]
pub fn texto_rangos(r: fe_store::admin::RangosPorRenovar) -> String {
    format!(
        "# HELP fe_rangos_por_agotarse Series de numeración con el 80 % o más usado.\n\
         # TYPE fe_rangos_por_agotarse gauge\nfe_rangos_por_agotarse {}\n\
         # HELP fe_rangos_por_vencer Series de numeración que vencen en menos de 30 días.\n\
         # TYPE fe_rangos_por_vencer gauge\nfe_rangos_por_vencer {}\n",
        r.por_agotarse, r.por_vencer
    )
}

fn ahora_seg() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texto_y_latido() {
        let m = Metricas::default();
        assert!(!m.vivo(Duration::from_secs(10)));
        m.latir();
        assert!(m.vivo(Duration::from_secs(10)));
        m.evento("enviar_dian", "completado");
        m.latencia_dian("SendBillSync", Duration::from_millis(120));
        m.latencia_smtp(Duration::from_millis(30));
        m.correo("enviado");
        m.respuesta_dian("aceptado");
        let t = m.texto(Some((3, 1.5)), Some(&[("entregar_adquirente", 2)]));
        assert!(t.contains(
            "fe_worker_eventos_total{evento=\"enviar_dian\",resultado=\"completado\"} 1"
        ));
        assert!(t.contains(
            "fe_worker_dian_latencia_segundos_bucket{metodo=\"SendBillSync\",le=\"0.250000\"} 1"
        ));
        assert!(t.contains("fe_worker_smtp_latencia_segundos_count 1"));
        assert!(t.contains("fe_outbox_pendientes 3"));
        assert!(t.contains("fe_outbox_fallidos{evento=\"entregar_adquirente\"} 2"));
        assert!(t.contains("fe_outbox_fallidos{evento=\"enviar_dian\"} 0"));
        assert!(t.contains("fe_outbox_fallidos{evento=\"enviar_evento\"} 0"));
        assert!(t.contains("fe_outbox_fallidos{evento=\"aceptacion_tacita\"} 0"));
        assert!(!t.contains("fe_contingencia_"), "sin barrido no hay series");
        m.contingencia(fe_store::contingencia::ResumenContingencia {
            periodos_abiertos: 1,
            retenidos: 3,
            vencidos: 2,
            rechazados: 1,
            rechazos: 5,
            proximo_limite: Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1)),
            ..Default::default()
        });
        let t = m.texto(None, None);
        assert!(t.contains("fe_contingencia_periodos_abiertos 1"));
        assert!(t.contains("fe_contingencia_documentos{estado=\"retenido\"} 3"));
        assert!(t.contains("fe_contingencia_documentos{estado=\"vencido\"} 2"));
        assert!(t.contains("fe_contingencia_documentos{estado=\"rechazado\"} 1"));
        assert!(t.contains("fe_contingencia_rechazos_total 5"));
        assert!(t.contains("fe_contingencia_proximo_limite_segundos -36"));
        assert!(
            !t.contains("fe_artefactos_pendientes_subir"),
            "sin conciliación no hay series"
        );
        m.subida("subido");
        m.subida("subido");
        m.resumen_subidas(fe_store::subidas::ResumenSubidas {
            pendientes: 4,
            atrasados: 1,
            antiguedad_segundos: 700,
        });
        let t = m.texto(None, None);
        assert!(t.contains("fe_worker_subidas_total{resultado=\"subido\"} 2"));
        assert!(t.contains("fe_artefactos_pendientes_subir 4"));
        assert!(t.contains("fe_artefactos_subida_atrasados 1"));
        assert!(t.contains("fe_artefactos_subida_antiguedad_segundos 700"));
        assert_eq!(m.conteo_subidas("subido"), 2);
        assert_eq!(m.conteo_eventos("completado"), 1);
    }
}
