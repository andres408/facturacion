//! Arnés de las pruebas de punta a punta del worker: Postgres efímero
//! (`fe_store::pruebas`), la API en proceso, el simulador de la DIAN, un
//! servidor SMTP de prueba en proceso (TLS implícito con CA efímera y
//! `AUTH PLAIN`) y el almacén en memoria.
//!
//! **Secretos:** tokens, PIN, clave técnica, llave PII y credenciales SMTP
//! son valores ficticios de prueba; la firma usa la PKI de prueba en memoria.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs
)]

pub mod radian;
pub mod smtp;

use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use fe_api::autenticacion::{ClavesApi, hash_token};
use fe_api::limite::LimitadorTasa;
use fe_api::secretos::SecretosMemoria;
use fe_api::servicios::Servicios;
use fe_api::{Config, Estado, router};
use fe_crypto::Signer;
use fe_crypto::pruebas::PkiPruebas;
use fe_dian::simulador::{ConfigSimulador, RangoSimulado, Simulador};
use fe_dian::{Ambiente, ClienteDian, ConfigCliente, Destino, PoliticaReintentos};
use fe_domain::catalogos::{
    CodigoMedioPago, Departamento, FormaPago, Municipio, Pais, RegimenTributario,
    ResponsabilidadFiscal, TipoDocumentoIdentidad, TipoOrganizacion, Tributo, UnidadMedida,
};
use fe_domain::{
    Cuerpo, Direccion, Identificacion, Impuesto, Linea, MedioPago, Tarifa, Tercero, calcular_dv,
};
use fe_store::almacen::AlmacenMemoria;
use fe_store::pii::ClavePii;
use fe_store::pruebas::{BdPrueba, bd, hoy, nit_aleatorio};
use fe_store::{ClaseDocumento, DocumentoGuardado, EstadoDocumento, Store};
use fe_worker::config::Parametros;
use fe_worker::correo::{ConfigSmtp, MensajeroSmtp, ModoTls};
use fe_worker::metricas::Metricas;
use fe_worker::procesar::radian::ConfigRadian;
use fe_worker::procesar::{Contexto, Fallas, Procesamiento, Reglas};
use rust_decimal::Decimal;
use secrecy::SecretString;
use tower::ServiceExt as _;
use uuid::Uuid;

use smtp::ServidorSmtp;

/// Token ficticio del cliente.
pub const TOKEN: &str = "fe_erp-a_00112233445566778899aabbccddeeff";
/// Token ficticio del operador con permiso `contingencia`.
pub const TOKEN_OPERADOR: &str = "fe_ops-a_99887766554433221100ffeeddccbbaa";
/// PIN ficticio.
pub const PIN: &str = "75315";
/// Clave técnica ficticia.
pub const CLAVE_TECNICA: &str = "clave-tecnica-ficticia-worker";
/// SoftwareID ficticio.
pub const SOFTWARE_ID: &str = "00000000-0000-4000-8000-0000000000bb";
/// Datos personales ficticios del adquirente (no deben salir en logs).
pub const NOMBRE_ADQ: &str = "Zacarías Prueba Ñandú";
/// Correo ficticio.
pub const CORREO_ADQ: &str = "zacarias.prueba@example.com";
/// Cédula ficticia.
pub const CEDULA_ADQ: &str = "1098765432";
/// Dominio del `Message-ID`.
pub const DOMINIO: &str = "fe-pruebas.example.com";
/// Usuario y contraseña ficticios del SMTP de prueba.
pub const SMTP_USUARIO: &str = "usuario-smtp-ficticio";
pub const SMTP_CLAVE: &str = "clave-smtp-ficticia";
/// Prefijo y resolución del rango de prueba.
pub const PREFIJO: &str = "SETP";
/// Prefijo del rango de contingencia (tipo 03) del emisor de prueba.
pub const PREFIJO_CONTINGENCIA: &str = "CONT";
pub const DESDE: i64 = 990_000_000;
pub const HASTA: i64 = 990_100_000;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn nit_id(n: &str) -> Identificacion {
    Identificacion::nueva(
        TipoDocumentoIdentidad::Nit,
        n,
        Some(calcular_dv(n).unwrap()),
    )
    .unwrap()
}

pub fn emisor(n: &str) -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaJuridica,
        identificacion: nit_id(n),
        razon_social: "Emisor de Pruebas S.A.S.".into(),
        regimen: RegimenTributario::Iva,
        responsabilidades: vec![ResponsabilidadFiscal::GranContribuyente],
        direccion: Some(Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("11").ok(),
            municipio: Municipio::try_from("11001").ok(),
            linea: "Cra. 7 # 12-34".into(),
            codigo_postal: Some("110111".into()),
        }),
        correo: None,
    }
}

pub fn adquirente(correo: bool) -> Tercero {
    Tercero {
        tipo_organizacion: TipoOrganizacion::PersonaNatural,
        identificacion: Identificacion::nueva(
            TipoDocumentoIdentidad::CedulaCiudadania,
            CEDULA_ADQ,
            None,
        )
        .unwrap(),
        razon_social: NOMBRE_ADQ.into(),
        regimen: RegimenTributario::NoAplica,
        responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
        direccion: None,
        correo: correo.then(|| CORREO_ADQ.into()),
    }
}

fn cuerpo(precio: &str) -> Cuerpo {
    Cuerpo {
        lineas: vec![Linea {
            descripcion: "Servicio de prueba".into(),
            cantidad: Decimal::ONE,
            unidad: UnidadMedida::UNIDAD,
            precio_unitario: Decimal::from_str(precio).unwrap(),
            descuentos_cargos: vec![],
            impuestos: vec![Impuesto {
                tributo: Tributo::Iva,
                tarifa: Tarifa::Porcentaje(Decimal::from(19)),
                base_gravable: None,
            }],
            muestra_gratis: None,
        }],
        ..Cuerpo::default()
    }
}

fn contado() -> MedioPago {
    MedioPago {
        forma: FormaPago::Contado,
        medio: CodigoMedioPago::try_from("10").unwrap(),
        vencimiento: None,
    }
}

pub fn factura_json(precio: &str, correo: bool) -> serde_json::Value {
    serde_json::json!({
        "tipo": "01",
        "operacion": "10",
        "prefijo": PREFIJO,
        "adquirente": adquirente(correo),
        "medios_pago": [contado()],
        "notas": ["Factura de prueba del worker"],
        "documento": cuerpo(precio),
    })
}

pub fn nota_credito_json(factura_id: &str) -> serde_json::Value {
    serde_json::json!({
        "operacion": "20",
        "concepto": "2",
        "referencia": { "documento_id": factura_id },
        "adquirente": adquirente(true),
        "medios_pago": [contado()],
        "documento": cuerpo("100.00"),
    })
}

pub fn firmador() -> Arc<dyn Signer> {
    let pki = PkiPruebas::global();
    Arc::new(pki.firmador(&pki.vigente).unwrap())
}

/// Firmador con un certificado de prueba del titular `t` (un NIT o una
/// cédula), generado una vez por proceso.
pub fn firmador_de(t: fe_crypto::pruebas::Titular<'_>) -> Arc<dyn Signer> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<dyn Signer>>>> = OnceLock::new();
    let clave = format!("{t:?}");
    let mut c = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(c.entry(clave).or_insert_with(|| {
        let pki = PkiPruebas::global();
        Arc::new(pki.firmador(&pki.firmante_de(&t).unwrap()).unwrap())
    }))
}

pub fn clave_pii() -> ClavePii {
    ClavePii::desde_hex(1, &SecretString::from("5a".repeat(32))).unwrap()
}

/// Respuesta HTTP de la API en proceso.
pub struct Resp {
    pub estado: StatusCode,
    pub cabeceras: HeaderMap,
    pub cuerpo: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.cuerpo).unwrap_or(serde_json::Value::Null)
    }
    pub fn cabecera(&self, n: &str) -> Option<&str> {
        self.cabeceras.get(n).and_then(|v| v.to_str().ok())
    }
}

/// Todo lo de una prueba.
pub struct Entorno {
    pub b: BdPrueba,
    pub api: Router,
    pub sim: Simulador,
    pub smtp: ServidorSmtp,
    pub almacen: Arc<AlmacenMemoria>,
    pub emisor_id: Uuid,
    pub nit: String,
    pub dian: Arc<ClienteDian>,
    /// Secretos, plazos y reloj del worker; el reloj es `now + desfase`.
    pub radian: ConfigRadian,
    /// Segundos que se adelanta el reloj del worker (aceptación tácita).
    pub desfase: Arc<std::sync::atomic::AtomicI64>,
    /// `Parametros::contingencia_automatica` de los workers que arranca.
    pub contingencia_automatica: Option<Duration>,
}

impl Entorno {
    /// `None` sin Postgres de prueba (la prueba se omite).
    pub async fn nuevo() -> Option<Self> {
        let b = bd().await?;
        let nit = nit_aleatorio();
        let emisor_id = b
            .emisor(&nit, serde_json::to_value(emisor(&nit)).unwrap())
            .await;
        b.rango(emisor_id, ClaseDocumento::Factura, PREFIJO, DESDE, HASTA)
            .await;
        b.rango(emisor_id, ClaseDocumento::NotaCredito, "NC", 1, 1000)
            .await;
        b.rango_contingencia(emisor_id, PREFIJO_CONTINGENCIA, 1, 1000)
            .await;
        let pki = PkiPruebas::global();
        let hoy = hoy();
        let sim = Simulador::iniciar(ConfigSimulador {
            clave_tecnica_rango: SecretString::from(CLAVE_TECNICA),
            pin: SecretString::from(PIN),
            test_set_id: SecretString::from("00000000-0000-4000-8000-0000000000cc"),
            software_id: SecretString::from(SOFTWARE_ID),
            nit: nit.clone(),
            ancla: pki.ancla(),
            certificado_cliente: None,
            rango: RangoSimulado {
                resolucion: "18760000001".into(),
                prefijo: PREFIJO.into(),
                desde: u64::try_from(DESDE).unwrap(),
                hasta: u64::try_from(HASTA).unwrap(),
                vigencia_desde: hoy.saturating_sub(time::Duration::days(365)).to_string(),
                vigencia_hasta: hoy.saturating_add(time::Duration::days(365)).to_string(),
            },
            rango_contingencia: Some(RangoSimulado {
                resolucion: "18760000099".into(),
                prefijo: PREFIJO_CONTINGENCIA.into(),
                desde: 1,
                hasta: 1000,
                vigencia_desde: hoy.saturating_sub(time::Duration::days(365)).to_string(),
                vigencia_hasta: hoy.saturating_add(time::Duration::days(365)).to_string(),
            }),
        })
        .await
        .unwrap();
        let mut cc = ConfigCliente::nueva(
            Destino::nuevo(sim.url(), Ambiente::Pruebas).unwrap(),
            vec![sim.ca_tls().clone()],
        );
        cc.timeout_conexion = Duration::from_secs(2);
        cc.timeout_solicitud = Duration::from_millis(1500);
        cc.reintentos = PoliticaReintentos {
            max_intentos: 3,
            base: Duration::from_millis(20),
            maximo: Duration::from_millis(100),
        };
        cc.espera_verificacion = Duration::from_millis(20);
        cc.consultas_verificacion = 1;
        // Circuito: enfriamiento corto (los escenarios de timeouts y 503
        // lo abren; en producción son 30 s).
        cc.circuito.enfriamiento = Duration::from_millis(300);
        let dian = Arc::new(ClienteDian::nuevo(cc, firmador()).unwrap());

        let almacen = Arc::new(AlmacenMemoria::nuevo());
        let claves = ClavesApi::analizar(&format!(
            "erp-a {nit} {}\nops-a {nit} {} contingencia\n",
            hex(&hash_token(TOKEN)),
            hex(&hash_token(TOKEN_OPERADOR))
        ))
        .unwrap();
        let secretos = Arc::new(
            SecretosMemoria::default()
                .con_software("software-pruebas", SOFTWARE_ID, PIN)
                .con_clave("rango-pruebas", CLAVE_TECNICA),
        );
        let desfase = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let d = Arc::clone(&desfase);
        let radian = ConfigRadian {
            secretos: secretos.clone(),
            plazos: fe_domain::radian::Plazos::default(),
            reloj: Arc::new(move || {
                time::OffsetDateTime::now_utc()
                    + time::Duration::seconds(d.load(std::sync::atomic::Ordering::SeqCst))
            }),
        };
        let s = Servicios {
            lecturas: b.api.clone(),
            store: b.api.clone(),
            emisiones: Arc::new(tokio::sync::Semaphore::new(8)),
            espera_emision: Duration::from_secs(5),
            almacen: almacen.clone(),
            firmador: Some(firmador()),
            secretos,
            claves,
            pii: Arc::new(clave_pii()),
            limitador: LimitadorTasa::nuevo(1000, 1000),
            limitador_anonimo: LimitadorTasa::nuevo(1000, 1000),
            vigencia_idempotencia: Duration::from_secs(3600),
            timeout_almacen: Duration::from_secs(5),
            anclas_recepcion: Some(Arc::new(fe_api::servicios::AnclasRecepcion::fijas(
                pki.ancla(),
            ))),
            plazos: fe_domain::radian::Plazos::default(),
            contingencia_forzada: std::collections::HashSet::new(),
            firma_de_carga: false,
        };
        let estado = Estado::con_servicios(s);
        estado.marcar_listo(true);
        let api = router(&Config::default(), estado);
        let smtp = ServidorSmtp::iniciar(SMTP_USUARIO, SMTP_CLAVE).await;
        Some(Self {
            b,
            api,
            sim,
            smtp,
            almacen,
            emisor_id,
            nit,
            dian,
            radian,
            desfase,
            contingencia_automatica: None,
        })
    }

    pub fn mensajero(&self) -> MensajeroSmtp {
        MensajeroSmtp::nuevo(&ConfigSmtp {
            host: "localhost".into(),
            puerto: self.smtp.puerto,
            tls: ModoTls::Implicito,
            ca_pem: Some(self.smtp.ca_pem.clone().into_bytes()),
            credenciales: Some((
                SecretString::from(SMTP_USUARIO),
                SecretString::from(SMTP_CLAVE),
            )),
            remitente: "Facturación <facturacion@fe-pruebas.example.com>".into(),
            hello: "fe-pruebas.example.com".into(),
            timeout: Duration::from_secs(5),
        })
        .unwrap()
    }

    pub fn reglas() -> Reglas {
        Reglas {
            dominio_correo: DOMINIO.into(),
            linea_negocio: Some("Pruebas".into()),
            espera_consulta: Duration::from_millis(200),
            espera_consulta_max: Duration::from_secs(1),
            reenviar_tras: 3,
            espera_correo: Duration::from_millis(200),
            espera_correo_max: Duration::from_millis(500),
            espera_error: Duration::from_millis(200),
            ..Reglas::default()
        }
    }

    pub fn contexto(
        &self,
        id: &str,
        fallas: Arc<Fallas>,
        lease: Option<Duration>,
    ) -> Arc<Contexto> {
        Arc::new(Contexto {
            store: self.b.worker.clone(),
            almacen: self.almacen.clone(),
            pii: Arc::new(clave_pii()),
            metricas: Arc::new(Metricas::default()),
            procesamiento: Procesamiento {
                dian: Arc::clone(&self.dian),
                firmador: firmador(),
                mensajero: Arc::new(self.mensajero()),
            },
            reglas: Self::reglas(),
            id_worker: id.into(),
            lease,
            radian: self.radian.clone(),
            fallas,
        })
    }

    /// Subida diferida rápida para las pruebas.
    pub fn parametros_subida() -> fe_worker::subidas::ParametrosSubida {
        fe_worker::subidas::ParametrosSubida {
            intervalo: Duration::from_millis(50),
            conciliacion: Duration::from_millis(100),
            espera_error: Duration::from_millis(200),
            espera_max: Duration::from_secs(1),
            ..fe_worker::subidas::ParametrosSubida::default()
        }
    }

    /// Arranca un worker en segundo plano. Lease corto (3 s, renovado cada
    /// segundo mientras procesa): una caída simulada se retoma enseguida.
    pub fn worker(&self, id: &str, fallas: Arc<Fallas>) -> WorkerEnCurso {
        let lease = Duration::from_secs(3);
        let ctx = self.contexto(id, fallas, Some(lease));
        let metricas = Arc::clone(&ctx.metricas);
        let p = Parametros {
            id_worker: id.into(),
            concurrencia: 4,
            sondeo: Duration::from_millis(50),
            lease,
            purga: Duration::from_secs(3600),
            gracia: Duration::from_secs(10),
            barrido_tacita: Duration::from_millis(100),
            barrido_contingencia: Duration::from_millis(100),
            aviso_contingencia: Duration::from_secs(12 * 3600),
            contingencia_automatica: self.contingencia_automatica,
            subida: Self::parametros_subida(),
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store = self.b.worker.clone();
        let m = Arc::clone(&metricas);
        let tarea = tokio::spawn(async move {
            fe_worker::ejecutar(store, m, Some(ctx), &p, async {
                let _ = rx.await;
            })
            .await;
        });
        WorkerEnCurso {
            apagar: Some(tx),
            tarea,
            metricas,
        }
    }

    pub async fn llamar(&self, req: Request<Body>) -> Resp {
        let r = self.api.clone().oneshot(req).await.unwrap();
        let estado = r.status();
        let cabeceras = r.headers().clone();
        let cuerpo = to_bytes(r.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        Resp {
            estado,
            cabeceras,
            cuerpo,
        }
    }

    pub async fn get(&self, ruta: &str) -> Resp {
        self.llamar(
            Request::get(ruta)
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    /// `POST` con un cuerpo crudo (XML o ZIP).
    pub async fn post_bytes(&self, ruta: &str, llave: &str, tipo: &str, cuerpo: Vec<u8>) -> Resp {
        self.llamar(
            Request::post(ruta)
                .header("content-type", tipo)
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("idempotency-key", llave)
                .body(Body::from(cuerpo))
                .unwrap(),
        )
        .await
    }

    /// `POST` JSON como el operador (permiso `contingencia`).
    pub async fn post_operador(&self, ruta: &str, llave: &str, cuerpo: &serde_json::Value) -> Resp {
        self.llamar(
            Request::post(ruta)
                .header("authorization", format!("Bearer {TOKEN_OPERADOR}"))
                .header("idempotency-key", llave)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(cuerpo).unwrap()))
                .unwrap(),
        )
        .await
    }

    pub async fn post(&self, ruta: &str, llave: &str, cuerpo: &serde_json::Value) -> Resp {
        self.llamar(
            Request::post(ruta)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("idempotency-key", llave)
                .body(Body::from(serde_json::to_vec(cuerpo).unwrap()))
                .unwrap(),
        )
        .await
    }

    /// Emite una factura por la API; devuelve (id, cufe).
    pub async fn emitir(&self, llave: &str, precio: &str, correo: bool) -> (Uuid, String) {
        let r = self
            .post("/v1/facturas", llave, &factura_json(precio, correo))
            .await;
        assert_eq!(
            r.estado.as_u16(),
            201,
            "{}",
            String::from_utf8_lossy(&r.cuerpo)
        );
        let j = r.json();
        (
            j["id"].as_str().unwrap().parse().unwrap(),
            j["cufe"].as_str().unwrap().to_owned(),
        )
    }

    pub async fn documento(&self, id: Uuid) -> DocumentoGuardado {
        self.b
            .worker
            .documento(self.emisor_id, id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Espera (hasta `limite`) a que `cond` se cumpla.
    pub async fn esperar<F, Fut>(&self, limite: Duration, que: &str, mut cond: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let t0 = Instant::now();
        while !cond().await {
            assert!(t0.elapsed() < limite, "tiempo agotado esperando: {que}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn esperar_estado(&self, id: Uuid, estado: EstadoDocumento) {
        let store = self.b.worker.clone();
        let e = self.emisor_id;
        self.esperar(Duration::from_secs(30), estado.as_str(), || {
            let store = store.clone();
            async move {
                store
                    .documento(e, id)
                    .await
                    .unwrap()
                    .is_some_and(|d| d.estado == estado)
            }
        })
        .await;
    }

    /// Espera a que el outbox del documento quede sin pendientes.
    pub async fn esperar_outbox_vacio(&self, id: Uuid) {
        let pool = self.b.worker.pool().clone();
        self.esperar(Duration::from_secs(30), "outbox vacío", || {
            let pool = pool.clone();
            async move {
                let n: i64 = fe_store::sqlx::query_scalar(
                    "SELECT count(*) FROM outbox WHERE documento_id = $1 AND completado_en IS NULL AND fallido_en IS NULL",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
                n == 0
            }
        })
        .await;
    }

    pub async fn esperar_correos(&self, n: usize) {
        let smtp = &self.smtp;
        self.esperar(Duration::from_secs(30), "correos", || async move {
            smtp.mensajes().len() >= n
        })
        .await;
    }

    pub fn store(&self) -> &Store {
        &self.b.worker
    }

    /// Vence (como administrador) el lease del evento pendiente `evento`
    /// del documento: simula que el dueño lo perdió.
    pub async fn vencer_lease(&self, id: Uuid, evento: &str) {
        let mut c = self.b.conexion_admin().await;
        let n = fe_store::sqlx::query(
            "UPDATE fe.outbox SET bloqueado_hasta = now() - interval '1 second'
              WHERE documento_id = $1 AND evento = $2
                AND completado_en IS NULL AND fallido_en IS NULL AND bloqueado_por IS NOT NULL",
        )
        .bind(id)
        .bind(evento)
        .execute(&mut c)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(n, 1, "lease a vencer");
    }

    /// SQL de administración sobre un documento.
    pub async fn admin_sql(&self, sql: &str, id: Uuid) {
        let mut c = self.b.conexion_admin().await;
        fe_store::sqlx::query(fe_store::sqlx::AssertSqlSafe(sql.to_owned()))
            .bind(id)
            .execute(&mut c)
            .await
            .unwrap();
    }
}

/// Worker corriendo en segundo plano.
pub struct WorkerEnCurso {
    apagar: Option<tokio::sync::oneshot::Sender<()>>,
    tarea: tokio::task::JoinHandle<()>,
    pub metricas: Arc<Metricas>,
}

impl WorkerEnCurso {
    /// Apagado ordenado.
    pub async fn detener(mut self) {
        if let Some(tx) = self.apagar.take() {
            let _ = tx.send(());
        }
        tokio::time::timeout(Duration::from_secs(20), &mut self.tarea)
            .await
            .expect("el worker no se detuvo")
            .unwrap();
    }
}
