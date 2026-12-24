//! Cliente contra el servidor DIAN simulado (feature `simulador`): flujo
//! aceptado y cada escenario de falla.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod comun;

use std::sync::Arc;
use std::time::Duration;

use comun::*;
use fe_crypto::pruebas::PkiPruebas;
use fe_dian::simulador::Escenario;
use fe_dian::{
    Ambiente, ClienteDian, ConfigCircuito, ConfigCliente, Destino, ErrorDian, ErrorTransporte,
    EstadoCircuito, EstadoZip, Metodo,
};
use secrecy::{ExposeSecret as _, SecretString};

const ZIP: &str = "z09003730760002600000001.zip";

fn sin_reintentos(sim: &fe_dian::simulador::Simulador) -> ConfigCliente {
    let mut c = config_cliente(sim);
    c.reintentos.max_intentos = 1;
    c
}

#[tokio::test]
async fn aceptado_y_consultas() {
    let sim = simulador().await;
    let c = cliente(&sim);
    let f = factura(990_000_001, Ambiente::Pruebas);
    let r = c.send_bill_sync(&f, ZIP).await.unwrap();
    assert!(r.aceptado());
    assert_eq!(r.clave_documento.as_deref(), Some(f.cufe()));
    let ar = String::from_utf8(r.application_response.clone().unwrap()).unwrap();
    assert!(ar.contains("<cbc:ResponseCode>02</cbc:ResponseCode>"));

    let s = c.get_status(f.cufe()).await.unwrap();
    assert!(s.aceptado());
    let x = c.get_xml_by_document_key(f.cufe()).await.unwrap();
    assert_eq!(x.codigo, "100");
    assert_eq!(x.xml.as_deref(), Some(f.xml()));

    let n = c
        .get_numbering_range(NIT, NIT, &SecretString::from(SOFTWARE_ID))
        .await
        .unwrap();
    assert_eq!(n.codigo_operacion, "100");
    assert_eq!(n.rangos[0].prefijo, "SETP");
    assert_eq!(
        n.rangos[0]
            .clave_tecnica_rango
            .as_ref()
            .map(|k| k.expose_secret().to_owned()),
        Some(CLAVE.to_owned())
    );
    let n = c
        .get_numbering_range("1", NIT, &SecretString::from(SOFTWARE_ID))
        .await
        .unwrap();
    assert_eq!(n.codigo_operacion, "301");

    // Un TrackId desconocido.
    assert!(matches!(
        c.get_status("abc123").await,
        Err(ErrorDian::NoEncontrado { codigo }) if codigo == "90"
    ));
    assert_eq!(sim.conteo(Metodo::SendBillSync), 1);
}

#[tokio::test]
async fn set_de_pruebas_con_procesamiento_y_nota() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        consultas_en_proceso: 2,
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f1 = factura(990_000_010, Ambiente::Pruebas);
    let f2 = factura(990_000_011, Ambiente::Pruebas);
    let id = SecretString::from(TEST_SET_ID);
    let l = c
        .send_test_set_async(&[f1.clone(), f2.clone()], ZIP, &id)
        .await
        .unwrap();
    assert!(l.errores.is_empty());
    let zip_key = l.zip_key.unwrap();
    assert_eq!(
        c.get_status_zip(&zip_key).await.unwrap(),
        EstadoZip::Procesando
    );
    assert_eq!(
        c.get_status_zip(&zip_key).await.unwrap(),
        EstadoZip::Procesando
    );
    let EstadoZip::Terminado(v) = c.get_status_zip(&zip_key).await.unwrap() else {
        panic!("terminado")
    };
    assert_eq!(v.len(), 2);
    assert!(v.iter().all(fe_dian::RespuestaDian::aceptado));

    // Nota crédito que referencia una factura aceptada del set.
    let nc = nota_credito(1, &f1);
    let l = c
        .send_test_set_async(std::slice::from_ref(&nc), ZIP, &id)
        .await
        .unwrap();
    let k = l.zip_key.unwrap();
    for _ in 0..2 {
        assert_eq!(c.get_status_zip(&k).await.unwrap(), EstadoZip::Procesando);
    }
    let EstadoZip::Terminado(v) = c.get_status_zip(&k).await.unwrap() else {
        panic!()
    };
    assert!(v[0].aceptado(), "{:?}", v[0].errores);

    // TestSetId equivocado: error de validación inicial, sin ZipKey.
    let l = c
        .send_test_set_async(
            &[factura(990_000_012, Ambiente::Pruebas)],
            ZIP,
            &SecretString::from("00000000-0000-4000-8000-0000000000cc"),
        )
        .await
        .unwrap();
    assert!(l.zip_key.is_none());
    assert_eq!(l.errores.len(), 1);
    // ZipKey desconocido.
    assert!(matches!(
        c.get_status_zip("00000000-0000-0000-0000-000000000000")
            .await,
        Err(ErrorDian::NoEncontrado { .. })
    ));
}

#[tokio::test]
async fn nota_que_referencia_factura_desconocida() {
    let sim = simulador().await;
    let c = cliente(&sim);
    let f = factura(990_000_020, Ambiente::Pruebas);
    let nc = nota_credito(2, &f);
    match c.send_bill_sync(&nc, ZIP).await {
        Err(ErrorDian::Rechazado(r)) => assert_eq!(r.reglas_rechazo(), vec!["CBG04"]),
        otro => panic!("{otro:?}"),
    }
}

#[tokio::test]
async fn rechazo_por_regla_sin_reintento() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        regla_forzada: Some(("FAJ43b".into(), "Regla forzada por el simulador".into())),
        ..Escenario::default()
    });
    let c = cliente(&sim);
    match c
        .send_bill_sync(&factura(990_000_030, Ambiente::Pruebas), ZIP)
        .await
    {
        Err(ErrorDian::Rechazado(r)) => {
            assert_eq!(r.codigo_texto, "99");
            assert_eq!(r.reglas_rechazo(), vec!["FAJ43b"]);
            let ar = String::from_utf8(r.application_response.clone().unwrap()).unwrap();
            assert!(ar.contains("<cbc:ResponseCode>04</cbc:ResponseCode>"));
        }
        otro => panic!("{otro:?}"),
    }
    assert_eq!(
        sim.conteo(Metodo::SendBillSync),
        1,
        "un rechazo no se reintenta"
    );
}

#[tokio::test]
async fn firma_invalida_ze02() {
    let sim = simulador().await;
    let c = cliente(&sim);
    let malo = alterar(&factura(990_000_040, Ambiente::Pruebas));
    match c.send_bill_sync(&malo, ZIP).await {
        Err(ErrorDian::Rechazado(r)) => {
            let reglas = r.reglas_rechazo();
            assert!(reglas.contains(&"ZE02".to_owned()), "{reglas:?}");
            // El total cambió: el CUFE ya no cuadra.
            assert!(reglas.contains(&"FAD06".to_owned()), "{reglas:?}");
        }
        otro => panic!("{otro:?}"),
    }
}

#[tokio::test]
async fn documento_duplicado() {
    let sim = simulador().await;
    let c = cliente(&sim);
    let f = factura(990_000_050, Ambiente::Pruebas);
    assert!(c.send_bill_sync(&f, ZIP).await.unwrap().aceptado());
    match c.send_bill_sync(&f, ZIP).await {
        Err(ErrorDian::Rechazado(r)) => assert!(r.es_duplicado()),
        otro => panic!("{otro:?}"),
    }
    // El original sigue aceptado.
    assert!(c.get_status(f.cufe()).await.unwrap().aceptado());
    assert_eq!(sim.aceptados(), 1);
}

#[tokio::test]
async fn soap_fault_sin_reintento() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        soap_fault: true,
        ..Escenario::default()
    });
    let c = cliente(&sim);
    match c.get_status("abc").await {
        Err(ErrorDian::SoapFault { codigo, .. }) => {
            assert_eq!(codigo, "s:Receiver/a:InternalServiceFault");
        }
        otro => panic!("{otro:?}"),
    }
    assert_eq!(sim.conteo(Metodo::GetStatus), 1);
    // El circuito no se abre por un Fault (el servicio respondió).
    assert_eq!(c.estado_circuito(), EstadoCircuito::Cerrado);
}

#[tokio::test]
async fn timeout_sin_procesar_se_reenvia_tras_get_status() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: false,
        espera_timeout: Duration::from_secs(3),
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f = factura(990_000_060, Ambiente::Pruebas);
    let r = c.send_bill_sync(&f, ZIP).await.unwrap();
    assert!(r.aceptado());
    assert!(
        sim.conteo(Metodo::GetStatus) >= 1,
        "verificó antes de reenviar"
    );
    assert_eq!(
        sim.conteo(Metodo::SendBillSync),
        1,
        "procesado una sola vez"
    );
    assert_eq!(sim.aceptados(), 1);
}

#[tokio::test]
async fn timeout_procesado_no_se_reenvia() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(3),
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f = factura(990_000_070, Ambiente::Pruebas);
    // La respuesta se perdió, pero GetStatus confirma el resultado.
    let r = c.send_bill_sync(&f, ZIP).await.unwrap();
    assert!(r.aceptado());
    assert_eq!(sim.conteo(Metodo::SendBillSync), 1, "no hubo reenvío");
    assert_eq!(sim.conteo(Metodo::GetStatus), 1);
}

/// Lote que llega con la respuesta perdida y `GetStatus` en 90 un rato
/// (la DIAN lo tiene en cola): cero reenvíos; el llamador reconcilia.
#[tokio::test]
async fn lote_incierto_nunca_se_reenvia() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(3),
        get_status_no_encontrado: 5,
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f = factura(990_000_071, Ambiente::Pruebas);
    match c
        .send_test_set_async(
            std::slice::from_ref(&f),
            ZIP,
            &SecretString::from(TEST_SET_ID),
        )
        .await
    {
        Err(ErrorDian::EnvioIncierto { metodo, .. }) => {
            assert_eq!(metodo, Metodo::SendTestSetAsync);
        }
        otro => panic!("{otro:?}"),
    }
    assert_eq!(sim.conteo(Metodo::SendTestSetAsync), 1, "cero reenvíos");
    assert_eq!(sim.conteo(Metodo::GetStatus), 0, "el cliente no adivina");
    // Reconciliación del llamador: 90 mientras está en cola, luego el
    // resultado real.
    let mut intentos = 0;
    let r = loop {
        intentos += 1;
        match c.get_status(f.cufe()).await {
            Err(ErrorDian::NoEncontrado { .. }) => {}
            otro => break otro,
        }
    };
    assert!(r.unwrap().aceptado());
    assert_eq!(intentos, 6);
    assert_eq!(sim.conteo(Metodo::SendTestSetAsync), 1);
}

/// Original aceptada, respuesta perdida, `GetStatus` todavía en 90 y
/// reenvío que la DIAN responde con la regla 90: el resultado es el de la
/// original (aceptada), no un rechazo.
#[tokio::test]
async fn reenvio_duplicado_devuelve_el_original() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(3),
        get_status_no_encontrado: 3,
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f = factura(990_000_072, Ambiente::Pruebas);
    let r = c.send_bill_sync(&f, ZIP).await.unwrap();
    assert!(r.aceptado());
    assert_eq!(r.clave_documento.as_deref(), Some(f.cufe()));
    assert_eq!(
        sim.conteo(Metodo::SendBillSync),
        2,
        "un reenvío tras 3 consultas en 90"
    );
    assert_eq!(sim.conteo(Metodo::GetStatus), 4);
    assert_eq!(sim.aceptados(), 1);
}

#[tokio::test]
async fn intermitente_503_se_recupera() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        fallos_503: 2,
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let f = factura(990_000_080, Ambiente::Pruebas);
    let r = c.send_bill_sync(&f, ZIP).await.unwrap();
    assert!(r.aceptado());
    assert_eq!(sim.conteo(Metodo::SendBillSync), 1);
    assert!(sim.solicitudes() >= 4, "{}", sim.solicitudes());

    // Una consulta con 503 seguidos agota los intentos con backoff.
    sim.fijar_escenario(Escenario {
        fallos_503: 10,
        ..Escenario::default()
    });
    let t0 = tokio::time::Instant::now();
    match c.get_status(f.cufe()).await {
        Err(ErrorDian::Transporte {
            error: ErrorTransporte::Http { estado: 503 },
            intentos: 4,
            ..
        }) => {}
        otro => panic!("{otro:?}"),
    }
    // Backoff: al menos la mitad de 20 + 40 + 80 ms.
    assert!(
        t0.elapsed() >= Duration::from_millis(70),
        "{:?}",
        t0.elapsed()
    );
}

#[tokio::test]
async fn circuito_se_abre_con_errores_seguidos() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        fallos_503: 100,
        ..Escenario::default()
    });
    let mut cfg = config_cliente(&sim);
    cfg.circuito = ConfigCircuito {
        umbral: 3,
        enfriamiento: Duration::from_secs(60),
    };
    let c = ClienteDian::nuevo(cfg, firmador()).unwrap();
    let _ = c.get_status("abc").await;
    assert_eq!(c.estado_circuito(), EstadoCircuito::Abierto);
    let antes = sim.solicitudes();
    assert!(matches!(
        c.get_status("abc").await,
        Err(ErrorDian::CircuitoAbierto)
    ));
    assert_eq!(
        sim.solicitudes(),
        antes,
        "con el circuito abierto no sale nada"
    );
}

#[tokio::test]
async fn respuesta_lenta_dentro_del_timeout() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        retraso: Duration::from_millis(300),
        ..Escenario::default()
    });
    let c = cliente(&sim);
    let r = c
        .send_bill_sync(&factura(990_000_090, Ambiente::Pruebas), ZIP)
        .await
        .unwrap();
    assert!(r.aceptado());
}

#[tokio::test]
async fn semaforo_limita_la_concurrencia() {
    let sim = simulador().await;
    sim.fijar_escenario(Escenario {
        retraso: Duration::from_millis(150),
        ..Escenario::default()
    });
    let mut cfg = config_cliente(&sim);
    cfg.concurrencia = 2;
    let c = Arc::new(ClienteDian::nuevo(cfg, firmador()).unwrap());
    let mut tareas = Vec::new();
    for _ in 0..6 {
        let c = Arc::clone(&c);
        tareas.push(tokio::spawn(async move { c.get_status("abc").await }));
    }
    for t in tareas {
        let _ = t.await.unwrap();
    }
    assert_eq!(sim.conteo(Metodo::GetStatus), 6);
    assert!(sim.max_simultaneas() <= 2, "{}", sim.max_simultaneas());
    assert_eq!(sim.max_simultaneas(), 2);
}

#[tokio::test]
async fn ws_security_con_certificado_no_confiable() {
    let sim = simulador().await;
    // Otra PKI: el simulador no confía en su raíz.
    let otra = PkiPruebas::nueva().unwrap();
    let f: Arc<dyn fe_crypto::Signer> = Arc::new(otra.firmador(&otra.vigente).unwrap());
    let c = ClienteDian::nuevo(sin_reintentos(&sim), f).unwrap();
    match c.get_status("abc").await {
        Err(ErrorDian::SoapFault { codigo, .. }) => assert!(codigo.ends_with("InvalidSecurity")),
        otro => panic!("{otro:?}"),
    }
}

#[tokio::test]
async fn tls_solo_con_las_anclas_fijadas() {
    let sim = simulador().await;
    // El ancla es la raíz de la PKI de firma, no la CA TLS del simulador.
    let mut cfg = config_cliente(&sim);
    cfg.anclas_tls = vec![pki().raiz.clone()];
    let c = ClienteDian::nuevo(cfg, firmador()).unwrap();
    match c.get_status("abc").await {
        Err(ErrorDian::Transporte {
            error: ErrorTransporte::Conexion,
            ..
        }) => {}
        otro => panic!("{otro:?}"),
    }
    assert_eq!(sim.conteo(Metodo::GetStatus), 0);
    // Sin anclas no se construye (nunca el almacén del sistema).
    let mut cfg = config_cliente(&sim);
    cfg.anclas_tls.clear();
    assert!(matches!(
        ClienteDian::nuevo(cfg, firmador()),
        Err(ErrorDian::Configuracion(_))
    ));
}

#[tokio::test]
async fn ambientes_no_se_mezclan() {
    let sim = simulador().await;
    let c = cliente(&sim);
    // XML de producción (ProfileExecutionID 1) hacia habilitación.
    let f = factura(990_000_100, Ambiente::Produccion);
    assert!(matches!(
        c.send_bill_sync(&f, ZIP).await,
        Err(ErrorDian::AmbienteInconsistente {
            documento: Ambiente::Produccion,
            destino: Ambiente::Pruebas
        })
    ));
    // XML de pruebas hacia producción; y el set solo en habilitación.
    let mut cfg = config_cliente(&sim);
    cfg.destino = Destino::produccion();
    let c = ClienteDian::nuevo(cfg, firmador()).unwrap();
    let f = factura(990_000_101, Ambiente::Pruebas);
    assert!(matches!(
        c.send_bill_sync(&f, ZIP).await,
        Err(ErrorDian::AmbienteInconsistente { .. })
    ));
    assert!(matches!(
        c.send_test_set_async(&[f], ZIP, &SecretString::from(TEST_SET_ID))
            .await,
        Err(ErrorDian::MetodoNoDisponible { .. })
    ));
    assert_eq!(sim.solicitudes(), 0, "nada salió a la red");
}

/// TLS mutuo opcional: contra un servidor que exige certificado de cliente,
/// conecta con `tls_mutuo` (certificado de firma) y falla sin él o con otro
/// certificado.
#[tokio::test]
async fn tls_mutuo_opcional() {
    let f = firmador();
    let mut cfg = config_simulador();
    cfg.certificado_cliente = Some(f.cadena().firmante().clone());
    let sim = fe_dian::simulador::Simulador::iniciar(cfg).await.unwrap();

    let sin = ClienteDian::nuevo(sin_reintentos(&sim), firmador()).unwrap();
    assert!(
        matches!(
            sin.get_status("abc").await,
            Err(ErrorDian::Transporte { .. })
        ),
        "sin certificado de cliente no conecta"
    );
    assert_eq!(sim.conteo(Metodo::GetStatus), 0);

    let otra = PkiPruebas::nueva().unwrap();
    let ajeno: Arc<dyn fe_crypto::Signer> = Arc::new(otra.firmador(&otra.vigente).unwrap());
    let mut c = sin_reintentos(&sim);
    c.tls_mutuo = true;
    let con_ajeno = ClienteDian::nuevo(c.clone(), ajeno).unwrap();
    assert!(matches!(
        con_ajeno.get_status("abc").await,
        Err(ErrorDian::Transporte { .. })
    ));
    assert_eq!(sim.conteo(Metodo::GetStatus), 0);

    let con = ClienteDian::nuevo(c, f).unwrap();
    assert!(matches!(
        con.get_status("abc").await,
        Err(ErrorDian::NoEncontrado { .. })
    ));
    assert_eq!(sim.conteo(Metodo::GetStatus), 1);
    // Y el set completo funciona igual con TLS mutuo.
    let doc = factura(990_000_120, Ambiente::Pruebas);
    assert!(con.send_bill_sync(&doc, ZIP).await.unwrap().aceptado());
}

/// Eventos RADIAN: CUDE, orden, duplicado y factura desconocida.
#[tokio::test]
async fn eventos_radian_orden_duplicado_y_cude() {
    use fe_domain::radian::TipoEvento as T;
    let sim = simulador().await;
    let c = cliente(&sim);
    let cufe = "ab".repeat(48);
    let t = ahora();
    // Factura desconocida para la DIAN: AAH07.
    match c
        .send_event_update_status(&evento(T::Acuse, "EV1", "FP1", &cufe, t))
        .await
    {
        Err(ErrorDian::Rechazado(r)) => {
            assert!(r.reglas_rechazo().iter().any(|x| x.contains("AAH07")))
        }
        otro => panic!("{otro:?}"),
    }
    sim.registrar_factura_externa(&cufe, "FP1", b"<Invoice/>");
    // 031 sin 030/032: LGC03.
    match c
        .send_event_update_status(&evento(T::Reclamo, "EV2", "FP1", &cufe, t))
        .await
    {
        Err(ErrorDian::Rechazado(r)) => {
            assert!(r.reglas_rechazo().iter().any(|x| x.contains("LGC03")))
        }
        otro => panic!("{otro:?}"),
    }
    let acuse = evento(T::Acuse, "EV3", "FP1", &cufe, t);
    assert!(c.send_event_update_status(&acuse).await.unwrap().aceptado());
    // Mismo evento otra vez (mismo CUDE) u otro 030: LGC01 "Evento
    // registrado previamente".
    match c.send_event_update_status(&acuse).await {
        Err(ErrorDian::Rechazado(r)) => assert!(r.es_evento_previo() && !r.es_duplicado()),
        otro => panic!("{otro:?}"),
    }
    match c
        .send_event_update_status(&evento(T::Acuse, "EV4", "FP1", &cufe, t))
        .await
    {
        Err(ErrorDian::Rechazado(r)) => {
            assert!(r.reglas_rechazo().iter().any(|x| x.contains("LGC01")))
        }
        otro => panic!("{otro:?}"),
    }
    assert!(
        c.send_event_update_status(&evento(T::ReciboBien, "EV5", "FP1", &cufe, t))
            .await
            .unwrap()
            .aceptado()
    );
    // GetStatus por el CUDE del evento.
    let e033 = evento(T::AceptacionExpresa, "EV6", "FP1", &cufe, t);
    assert!(c.send_event_update_status(&e033).await.unwrap().aceptado());
    assert!(c.get_status(e033.cufe()).await.unwrap().aceptado());
    assert_eq!(sim.eventos_de(&cufe), vec!["030", "032", "033"]);
    // GetXmlByDocumentKey de una factura de tercero: el XML sembrado.
    let x = c.get_xml_by_document_key(&cufe).await.unwrap();
    assert_eq!(
        (x.codigo.as_str(), x.xml.as_deref()),
        ("100", Some(b"<Invoice/>".as_slice()))
    );
    let x = c.get_xml_by_document_key(&"ef".repeat(48)).await.unwrap();
    assert_eq!((x.codigo.as_str(), x.xml), ("205", None));
    // CUDE alterado: AAD06.
    let e = evento(T::Reclamo, "EV7", "FP1", &cufe, t);
    let v = String::from_utf8(e.xml().to_vec())
        .unwrap()
        .replace("<cbc:ID>EV7</cbc:ID>", "<cbc:ID>EV8</cbc:ID>");
    let alterado = fe_dian::DocumentoFirmado::nuevo(e.nombre(), v.into_bytes()).unwrap();
    match c.send_event_update_status(&alterado).await {
        Err(ErrorDian::Rechazado(r)) => {
            assert!(
                r.reglas_rechazo().iter().any(|x| x.contains("AAD06")),
                "{r:?}"
            );
        }
        otro => panic!("{otro:?}"),
    }
}

/// Respuesta perdida de un evento ya procesado: `GetStatus(CUDE)` lo
/// encuentra (el worker no lo reenvía).
#[tokio::test]
async fn evento_incierto_se_reconcilia_con_get_status() {
    use fe_domain::radian::TipoEvento as T;
    let sim = simulador().await;
    let c = ClienteDian::nuevo(sin_reintentos(&sim), firmador()).unwrap();
    let cufe = "cd".repeat(48);
    sim.registrar_factura_externa(&cufe, "FP9", b"<Invoice/>");
    sim.fijar_escenario(Escenario {
        timeouts: 1,
        procesar_en_timeout: true,
        espera_timeout: Duration::from_secs(3),
        ..Escenario::default()
    });
    let ev = evento(T::Acuse, "EV1", "FP9", &cufe, ahora());
    let r = c.send_event_update_status(&ev).await;
    assert!(r.is_err() || r.as_ref().is_ok_and(fe_dian::RespuestaDian::aceptado));
    assert!(c.get_status(ev.cufe()).await.unwrap().aceptado());
    assert_eq!(sim.conteo(Metodo::SendEventUpdateStatus), 1);
}

/// Fase 6B: la transcripción tipo 03 se acepta con CUDE, la referencia a
/// la factura de talonario y el rango de contingencia; sin referencia
/// (FAI01), con un número del rango normal o una factura 01 con el rango
/// de contingencia (FAD05d) se rechaza.
#[tokio::test]
async fn contingencia_tipo_03_y_rangos_sin_mezclar() {
    use fe_domain::catalogos::TipoFactura;
    let sim = simulador().await;
    let c = cliente(&sim);
    let ctx_c = contexto_contingencia();
    let ok = factura_tipo("CONT7", TipoFactura::Talonario, &ctx_c, false);
    let r = c.send_bill_sync(&ok, ZIP).await.unwrap();
    assert!(r.aceptado(), "{r:?}");
    assert!(c.get_status(ok.cufe()).await.unwrap().aceptado());

    let reglas = |d: fe_dian::DocumentoFirmado| {
        let c = cliente(&sim);
        async move {
            match c.send_bill_sync(&d, ZIP).await {
                Err(ErrorDian::Rechazado(r)) => r.reglas_rechazo(),
                otro => panic!("{otro:?}"),
            }
        }
    };
    let sin_ref = factura_tipo("CONT8", TipoFactura::Talonario, &ctx_c, true);
    assert_eq!(reglas(sin_ref).await, vec!["FAI01"]);
    let rango_normal = factura_tipo(
        "SETP990000400",
        TipoFactura::Talonario,
        &contexto(Ambiente::Pruebas),
        false,
    );
    assert_eq!(reglas(rango_normal).await, vec!["FAD05d"]);
    let venta_en_contingencia = factura_tipo("CONT9", TipoFactura::Venta, &ctx_c, false);
    assert_eq!(reglas(venta_en_contingencia).await, vec!["FAD05d"]);
}
