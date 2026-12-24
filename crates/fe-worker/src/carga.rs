//! Modo de **prueba de carga** (feature `carga`, nunca en producción):
//! `FE_DIAN=simulador` levanta el simulador DIAN de `fe-dian` dentro del
//! proceso (TLS efímero en `127.0.0.1`) y el worker le envía todo; con
//! `FE_FIRMA=carga` el sobre SOAP y el `AttachedDocument` se firman con la
//! PKI de prueba en memoria de este proceso (ver `FE_SIMULADOR_ANCLA_DIR`).
//!
//! | Variable | Uso |
//! | --- | --- |
//! | `FE_SIMULADOR_NIT` | NIT del emisor de la prueba |
//! | `FE_SECRETOS_DIR`, `FE_SIMULADOR_SOFTWARE_REF`, `FE_SIMULADOR_CLAVE_REF` | directorios (`software_id.txt`, `pin.txt`; `clave_tecnica.txt`) con los secretos **ficticios** de la prueba, los mismos que usa `fe-api` |
//! | `FE_SIMULADOR_RESOLUCION`, `FE_SIMULADOR_PREFIJO`, `FE_SIMULADOR_DESDE`, `FE_SIMULADOR_HASTA` | rango de numeración (vigencia: hoy ± 1 año) |
//! | `FE_SIMULADOR_ANCLA_DIR` | parte pública de la PKI de prueba de `fe-api` (`raiz.pem`, `subordinada.pem`, `crl.pem`, que publica con `FE_CARGA_ANCLA_DIR`): cada proceso genera su propia PKI, así que el simulador confía en la de la API (firma de los documentos) y en la de este proceso (WS-Security) |
//!
//! Nunca llama a la DIAN real: el destino es la URL local del simulador.

use std::path::Path;

use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::{AnclaConfianza, Certificado, Crl};
use fe_dian::simulador::{ConfigSimulador, RangoSimulado, Simulador};
use fe_dian::{Ambiente, Destino};
use secrecy::SecretString;

use crate::config::leer_secreto;

fn requerida<F: Fn(&str) -> Option<String>>(b: &F, k: &str) -> Result<String, String> {
    b(k).filter(|v| !v.is_empty())
        .ok_or_else(|| format!("falta {k}"))
}

fn numero<F: Fn(&str) -> Option<String>>(b: &F, k: &str) -> Result<u64, String> {
    requerida(b, k)?
        .parse()
        .map_err(|_| format!("{k} no es un número válido"))
}

/// Raíces, intermedias y CRL de la PKI de la API (archivos) y de la propia.
fn ancla_combinada(pki: &PkiPruebas, dir: &str) -> Result<AnclaConfianza, String> {
    let leer = |n: &str| {
        std::fs::read_to_string(Path::new(dir).join(n))
            .map_err(|_| format!("FE_SIMULADOR_ANCLA_DIR: falta {n}"))
    };
    let certs = |n: &str| -> Result<Vec<Certificado>, String> {
        Certificado::desde_pem(&leer(n)?).map_err(|e| format!("{n}: {e}"))
    };
    let mut raices = certs("raiz.pem")?;
    raices.push(pki.raiz.clone());
    let mut intermedios = certs("subordinada.pem")?;
    intermedios.push(pki.subordinada.clone());
    let mut crls = Crl::desde_pem(&leer("crl.pem")?).map_err(|e| format!("crl.pem: {e}"))?;
    crls.push(pki.crl.clone());
    crls.push(pki.crl_raiz.clone());
    Ok(AnclaConfianza::nueva(raices, intermedios, crls))
}

/// Arranca el simulador; devuelve el simulador (vive lo que el proceso),
/// el destino y las anclas TLS para el cliente DIAN.
///
/// # Errors
/// Mensaje sin secretos.
pub async fn simulador<F: Fn(&str) -> Option<String>>(
    b: &F,
) -> Result<(Simulador, Destino, Vec<Certificado>), String> {
    let dir = requerida(b, "FE_SECRETOS_DIR")?;
    let software = Path::new(&dir).join(requerida(b, "FE_SIMULADOR_SOFTWARE_REF")?);
    let clave = Path::new(&dir).join(requerida(b, "FE_SIMULADOR_CLAVE_REF")?);
    let hoy = time::OffsetDateTime::now_utc().date();
    let pki = PkiPruebas::global();
    let ancla = ancla_combinada(pki, &requerida(b, "FE_SIMULADOR_ANCLA_DIR")?)?;
    let sim = Simulador::iniciar(ConfigSimulador {
        clave_tecnica_rango: leer_secreto(&clave.join("clave_tecnica.txt"))?,
        pin: leer_secreto(&software.join("pin.txt"))?,
        test_set_id: SecretString::from(uuid::Uuid::new_v4().to_string()),
        software_id: leer_secreto(&software.join("software_id.txt"))?,
        nit: requerida(b, "FE_SIMULADOR_NIT")?,
        ancla,
        certificado_cliente: None,
        rango: RangoSimulado {
            resolucion: requerida(b, "FE_SIMULADOR_RESOLUCION")?,
            prefijo: requerida(b, "FE_SIMULADOR_PREFIJO")?,
            desde: numero(b, "FE_SIMULADOR_DESDE")?,
            hasta: numero(b, "FE_SIMULADOR_HASTA")?,
            vigencia_desde: hoy.saturating_sub(time::Duration::days(365)).to_string(),
            vigencia_hasta: hoy.saturating_add(time::Duration::days(365)).to_string(),
        },
        rango_contingencia: None,
    })
    .await
    .map_err(|e| format!("simulador: {e}"))?;
    let destino = Destino::nuevo(sim.url(), Ambiente::Pruebas).map_err(|e| e.to_string())?;
    let anclas = vec![sim.ca_tls().clone()];
    tracing::warn!(
        codigo = "simulador_dian",
        "FE_DIAN=simulador: simulador DIAN en proceso (solo prueba de carga)"
    );
    Ok((sim, destino, anclas))
}
