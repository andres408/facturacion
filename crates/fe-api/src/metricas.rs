//! Métricas Prometheus (formato de texto 0.0.4), sin dependencias extra.
//!
//! - `fe_api_peticiones_total{ruta,metodo,codigo}`: contador.
//! - `fe_api_latencia_segundos{ruta,metodo}`: histograma.
//! - `fe_api_documentos_emitidos_total{clase}`: contador.
//! - `fe_documentos{estado}`, `fe_outbox_pendientes`,
//!   `fe_outbox_antiguedad_segundos`: leídas de la base al momento del
//!   scrape.
//!
//! `ruta` es la plantilla de axum (`/v1/documentos/{id}`), nunca la URI: sin
//! identificadores ni datos en las etiquetas y con cardinalidad acotada.
//! Se sirven en un puerto aparte (`FE_API_METRICS_BIND`), no publicado al
//! host: solo la red interna (Prometheus) llega a él.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

use fe_store::{EstadoDocumento, Store};

/// Límites de los buckets del histograma, en microsegundos.
const BUCKETS_US: [u64; 12] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
    5_000_000, 10_000_000,
];

#[derive(Debug, Default, Clone)]
struct Histograma {
    cubetas: [u64; BUCKETS_US.len()],
    suma_us: u64,
    cuenta: u64,
}

#[derive(Debug, Default)]
struct Interno {
    peticiones: BTreeMap<(String, String, u16), u64>,
    latencias: BTreeMap<(String, String), Histograma>,
    emitidos: BTreeMap<&'static str, u64>,
}

/// Registro de métricas del proceso.
#[derive(Debug, Default)]
pub struct Metricas {
    interno: Mutex<Interno>,
}

/// Segundos con 6 decimales a partir de microsegundos, sin flotantes.
fn segundos(us: u64) -> String {
    format!("{}.{:06}", us / 1_000_000, us % 1_000_000)
}

fn escapar(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Metricas {
    /// Registra una petición atendida.
    pub fn observar(&self, ruta: &str, metodo: &str, codigo: u16, duracion: Duration) {
        let us = u64::try_from(duracion.as_micros()).unwrap_or(u64::MAX);
        let Ok(mut m) = self.interno.lock() else {
            return;
        };
        let c = m
            .peticiones
            .entry((ruta.to_owned(), metodo.to_owned(), codigo))
            .or_default();
        *c = c.saturating_add(1);
        let h = m
            .latencias
            .entry((ruta.to_owned(), metodo.to_owned()))
            .or_default();
        for (i, limite) in BUCKETS_US.iter().enumerate() {
            if us <= *limite
                && let Some(b) = h.cubetas.get_mut(i)
            {
                *b = b.saturating_add(1);
            }
        }
        h.suma_us = h.suma_us.saturating_add(us);
        h.cuenta = h.cuenta.saturating_add(1);
    }

    /// Registra un documento emitido.
    pub fn emitido(&self, clase: &'static str) {
        if let Ok(mut m) = self.interno.lock() {
            let c = m.emitidos.entry(clase).or_default();
            *c = c.saturating_add(1);
        }
    }

    /// Texto de exposición. Con `store`, agrega las métricas de la base
    /// (con un timeout corto; si falla, `fe_metricas_bd_ok 0`).
    pub async fn exponer(&self, store: Option<&Store>) -> String {
        let mut s = self.exponer_proceso();
        if let Some(store) = store {
            let consulta = async {
                let estados = store.conteo_por_estado().await?;
                let outbox = store.resumen_outbox().await?;
                Ok::<_, fe_store::ErrorStore>((estados, outbox))
            };
            match tokio::time::timeout(Duration::from_secs(2), consulta).await {
                Ok(Ok((estados, (pendientes, edad)))) => {
                    let _ = writeln!(s, "# HELP fe_documentos Documentos por estado.");
                    let _ = writeln!(s, "# TYPE fe_documentos gauge");
                    for e in EstadoDocumento::TODOS {
                        let n = estados.iter().find(|(x, _)| *x == e).map_or(0, |(_, n)| *n);
                        let _ = writeln!(s, "fe_documentos{{estado=\"{}\"}} {n}", e.as_str());
                    }
                    let _ = writeln!(
                        s,
                        "# HELP fe_outbox_pendientes Eventos del outbox sin completar."
                    );
                    let _ = writeln!(s, "# TYPE fe_outbox_pendientes gauge");
                    let _ = writeln!(s, "fe_outbox_pendientes {pendientes}");
                    let _ = writeln!(
                        s,
                        "# HELP fe_outbox_antiguedad_segundos Antigüedad del evento pendiente más viejo."
                    );
                    let _ = writeln!(s, "# TYPE fe_outbox_antiguedad_segundos gauge");
                    let _ = writeln!(s, "fe_outbox_antiguedad_segundos {edad}");
                    let _ = writeln!(s, "fe_metricas_bd_ok 1");
                }
                _ => {
                    let _ = writeln!(s, "fe_metricas_bd_ok 0");
                }
            }
        }
        s
    }

    fn exponer_proceso(&self) -> String {
        let mut s = String::with_capacity(4096);
        let Ok(m) = self.interno.lock() else {
            return s;
        };
        let _ = writeln!(
            s,
            "# HELP fe_api_peticiones_total Peticiones HTTP atendidas."
        );
        let _ = writeln!(s, "# TYPE fe_api_peticiones_total counter");
        for ((ruta, metodo, codigo), n) in &m.peticiones {
            let _ = writeln!(
                s,
                "fe_api_peticiones_total{{ruta=\"{}\",metodo=\"{}\",codigo=\"{codigo}\"}} {n}",
                escapar(ruta),
                escapar(metodo)
            );
        }
        let _ = writeln!(
            s,
            "# HELP fe_api_latencia_segundos Latencia de las peticiones HTTP."
        );
        let _ = writeln!(s, "# TYPE fe_api_latencia_segundos histogram");
        for ((ruta, metodo), h) in &m.latencias {
            let etiquetas = format!("ruta=\"{}\",metodo=\"{}\"", escapar(ruta), escapar(metodo));
            for (limite, n) in BUCKETS_US.iter().zip(h.cubetas.iter()) {
                let _ = writeln!(
                    s,
                    "fe_api_latencia_segundos_bucket{{{etiquetas},le=\"{}\"}} {n}",
                    segundos(*limite)
                );
            }
            let _ = writeln!(
                s,
                "fe_api_latencia_segundos_bucket{{{etiquetas},le=\"+Inf\"}} {}",
                h.cuenta
            );
            let _ = writeln!(
                s,
                "fe_api_latencia_segundos_sum{{{etiquetas}}} {}",
                segundos(h.suma_us)
            );
            let _ = writeln!(
                s,
                "fe_api_latencia_segundos_count{{{etiquetas}}} {}",
                h.cuenta
            );
        }
        let _ = writeln!(
            s,
            "# HELP fe_api_documentos_emitidos_total Documentos firmados y encolados."
        );
        let _ = writeln!(s, "# TYPE fe_api_documentos_emitidos_total counter");
        for (clase, n) in &m.emitidos {
            let _ = writeln!(
                s,
                "fe_api_documentos_emitidos_total{{clase=\"{clase}\"}} {n}"
            );
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segundos_sin_flotantes() {
        assert_eq!(segundos(1_500_000), "1.500000");
        assert_eq!(segundos(25), "0.000025");
    }

    #[tokio::test]
    async fn histograma_acumulativo() {
        let m = Metricas::default();
        m.observar("/health", "GET", 200, Duration::from_millis(3));
        m.observar("/health", "GET", 200, Duration::from_millis(30));
        m.emitido("factura");
        let t = m.exponer(None).await;
        assert!(
            t.contains("fe_api_peticiones_total{ruta=\"/health\",metodo=\"GET\",codigo=\"200\"} 2")
        );
        assert!(t.contains(
            "fe_api_latencia_segundos_bucket{ruta=\"/health\",metodo=\"GET\",le=\"0.005000\"} 1"
        ));
        assert!(t.contains(
            "fe_api_latencia_segundos_bucket{ruta=\"/health\",metodo=\"GET\",le=\"0.050000\"} 2"
        ));
        assert!(t.contains("fe_api_latencia_segundos_count{ruta=\"/health\",metodo=\"GET\"} 2"));
        assert!(t.contains("fe_api_documentos_emitidos_total{clase=\"factura\"} 1"));
    }
}
