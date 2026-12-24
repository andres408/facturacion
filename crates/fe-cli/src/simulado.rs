//! `--simulado`: servidor DIAN simulado en `127.0.0.1`, PKI de prueba en
//! memoria y secretos **ficticios** (no son de ningún software real).
//!
//! Usa el emisor y la numeración de `deploy/fe-cli.ejemplo.json`; ignora
//! `--config`. El simulador responde "en proceso" una vez por ZIP para
//! ejercitar la consulta de `GetStatusZip`.

use std::sync::Arc;
use std::time::Duration;

use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::{ClaveTecnica, PinSoftware, Signer};
use fe_dian::simulador::{ConfigSimulador, Escenario, RangoSimulado, Simulador};
use fe_dian::{Ambiente, ClienteDian, ConfigCliente, Destino};
use secrecy::SecretString;

use crate::config::Config;
use crate::flujo::{Entorno, ErrorCli, adquirentes, contexto};
use crate::set::Emision;

const EJEMPLO: &str = include_str!("../../../deploy/fe-cli.ejemplo.json");

// Valores ficticios, solo para el simulador.
const CLAVE_FICTICIA: &str = "clave-tecnica-ficticia-del-simulador";
const PIN_FICTICIO: &str = "00000";
const SOFTWARE_FICTICIO: &str = "00000000-0000-4000-8000-00000000510a";
const TEST_SET_FICTICIO: &str = "00000000-0000-4000-8000-00000000510b";

fn e<E: std::fmt::Display>(x: E) -> ErrorCli {
    ErrorCli::Config(format!("simulado: {x}"))
}

pub(crate) async fn entorno() -> Result<Entorno, ErrorCli> {
    let config: Config = serde_json::from_str(EJEMPLO).map_err(e)?;
    let pki = PkiPruebas::global();
    let n = &config.numeracion;
    let sim = Simulador::iniciar(ConfigSimulador {
        clave_tecnica_rango: SecretString::from(CLAVE_FICTICIA),
        pin: SecretString::from(PIN_FICTICIO),
        test_set_id: SecretString::from(TEST_SET_FICTICIO),
        software_id: SecretString::from(SOFTWARE_FICTICIO),
        nit: config.nit().to_owned(),
        ancla: pki.ancla(),
        certificado_cliente: None,
        rango: RangoSimulado {
            resolucion: n.resolucion.clone(),
            prefijo: n.prefijo.clone(),
            desde: n.desde,
            hasta: n.hasta,
            vigencia_desde: n.vigencia_desde.to_string(),
            vigencia_hasta: n.vigencia_hasta.to_string(),
        },
        // El set de pruebas no incluye transcripciones de contingencia.
        rango_contingencia: None,
    })
    .await
    .map_err(e)?;
    sim.fijar_escenario(Escenario {
        consultas_en_proceso: 1,
        ..Escenario::default()
    });
    let firmador: Arc<dyn Signer> = Arc::new(pki.firmador(&pki.vigente).map_err(e)?);
    let mut cfg = ConfigCliente::nueva(
        Destino::nuevo(sim.url(), Ambiente::Pruebas)?,
        vec![sim.ca_tls().clone()],
    );
    cfg.espera_verificacion = Duration::from_millis(50);
    // Simulador local: un timeout corto basta y acelera los escenarios.
    cfg.timeout_solicitud = Duration::from_secs(3);
    let cliente = ClienteDian::nuevo(cfg, Arc::clone(&firmador))?;
    let software_id = SecretString::from(SOFTWARE_FICTICIO);
    let emision = Emision {
        contexto: contexto(&config, &software_id)?,
        emisor: config.emisor.clone(),
        adquirentes: adquirentes(&config)?,
        clave: ClaveTecnica::nueva(CLAVE_FICTICIA.into()).map_err(e)?,
        pin: PinSoftware::nuevo(PIN_FICTICIO.into()).map_err(e)?,
    };
    Ok(Entorno {
        cliente,
        firmador,
        emision,
        ancla: pki.ancla(),
        test_set_id: Some(SecretString::from(TEST_SET_FICTICIO)),
        software_id,
        nit: config.nit().to_owned(),
        nit_proveedor: config.nit().to_owned(),
        ppp: config.ppp.clone(),
        numeracion: config.numeracion.clone(),
        simulado: true,
        _guarda: Some(Box::new(sim)),
    })
}
