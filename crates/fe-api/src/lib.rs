//! `fe-api`: API HTTP de entrada del sistema de facturación electrónica.
//!
//! Recibe documentos del ERP, los valida, los numera, los firma y los encola
//! para el worker (ver [`emision`]).
//!
//! | Ruta | Uso |
//! | --- | --- |
//! | `POST /v1/facturas`, `/v1/notas-credito`, `/v1/notas-debito` | emitir (con `Idempotency-Key`) |
//! | `GET /v1/documentos/{id}` | estado y totales |
//! | `GET /v1/documentos/{id}/xml` | XML firmado |
//! | `GET /v1/documentos/{id}/pdf` | representación gráfica (la genera el worker al aceptarse; antes `409`) |
//! | `GET /v1/documentos/{id}/attached` | `AttachedDocument` firmado (ídem) |
//! | `POST /v1/documentos/{id}/eventos-recibidos` | evento RADIAN del adquirente sobre una factura propia ([`recepcion`]) |
//! | `POST /v1/recepcion`, `GET /v1/recepcion/{id}`, `POST /v1/recepcion/{id}/eventos` | buzón de facturas de proveedores y eventos 030-033 ([`recepcion`]) |
//! | `GET /v1/contingencia`, `POST /v1/contingencia`, `POST /v1/contingencia/restablecer` | modo contingencia tipo 03 del emisor (permiso `contingencia`; [`contingencia`]) |
//! | `GET /health`, `GET /ready` | vida del proceso; listo (base y esquema) |
//! | `GET /metrics` | **solo** en el puerto interno `FE_API_METRICS_BIND` |
//!
//! Capas: id de petición y métricas ([`observabilidad`]), errores RFC 9457
//! ([`problema`]), timeout de atención (503), límite de cuerpo (413),
//! autenticación por API key con alcance por emisor ([`autenticacion`]),
//! límite de tasa por cliente ([`limite`]); y en el accept loop, tope de
//! conexiones y timeout de lectura de cabeceras (contra slowloris,
//! configurado en el `Builder` HTTP/1 de `hyper`).
#![forbid(unsafe_code)]

pub mod admin;
pub mod autenticacion;
pub mod consultas;
pub mod contingencia;
pub mod emision;
pub mod limite;
pub mod metricas;
pub mod observabilidad;
pub mod problema;
pub mod recepcion;
pub mod secretos;
pub mod servicios;
pub mod solicitudes;

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::metricas::Metricas;
use crate::problema::ErrorApi;
use crate::servicios::Servicios;

/// Puerto por defecto si `FE_API_PORT` no está definido.
pub const PUERTO_POR_DEFECTO: u16 = 8080;
/// Tamaño máximo de cuerpo por defecto (1 MiB).
pub const LIMITE_CUERPO_POR_DEFECTO: usize = 1024 * 1024;
/// Timeout por defecto de cada petición, en segundos.
pub const TIMEOUT_POR_DEFECTO_SEG: u64 = 10;
/// Timeout por defecto para recibir las cabeceras completas, en segundos.
pub const TIMEOUT_CABECERAS_POR_DEFECTO_SEG: u64 = 5;
/// Conexiones simultáneas por defecto.
pub const MAX_CONEXIONES_POR_DEFECTO: usize = 512;
/// Tiempo máximo para drenar conexiones abiertas durante el apagado.
pub const GRACIA_APAGADO: Duration = Duration::from_secs(15);

/// Estado HTTP devuelto cuando un handler excede el timeout de atención.
/// 503 (y no 408): el cliente sí envió la petición a tiempo; es el servicio
/// el que no alcanzó a responder.
pub const ESTADO_TIMEOUT: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

/// Configuración del servidor, leída de variables de entorno no secretas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Dirección IP donde escucha el servidor.
    pub bind: IpAddr,
    /// Puerto TCP.
    pub puerto: u16,
    /// Tamaño máximo del cuerpo de una petición, en bytes.
    pub limite_cuerpo: usize,
    /// Tiempo máximo de atención de una petición.
    pub timeout: Duration,
    /// Tiempo máximo para recibir las cabeceras de una petición.
    pub timeout_cabeceras: Duration,
    /// Conexiones TCP simultáneas; al llegar al tope no se aceptan más
    /// (quedan en la cola del kernel) hasta que se libere una.
    pub max_conexiones: usize,
    /// Dirección del listener de `/metrics` (solo red interna). `None`: no
    /// se exponen.
    pub metricas: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            puerto: PUERTO_POR_DEFECTO,
            limite_cuerpo: LIMITE_CUERPO_POR_DEFECTO,
            timeout: Duration::from_secs(TIMEOUT_POR_DEFECTO_SEG),
            timeout_cabeceras: Duration::from_secs(TIMEOUT_CABECERAS_POR_DEFECTO_SEG),
            max_conexiones: MAX_CONEXIONES_POR_DEFECTO,
            metricas: None,
        }
    }
}

fn segundos_positivos(nombre: &str, v: &str) -> Result<Duration, String> {
    match v.parse::<u64>() {
        Ok(0) | Err(_) => Err(format!("{nombre} debe ser un entero mayor que 0")),
        Ok(s) => Ok(Duration::from_secs(s)),
    }
}

impl Config {
    /// Construye la configuración a partir de una función de búsqueda de
    /// variables (permite probar sin tocar el entorno del proceso).
    ///
    /// Variables: `FE_API_BIND`, `FE_API_PORT`, `FE_API_BODY_LIMIT_BYTES`,
    /// `FE_API_REQUEST_TIMEOUT_SECS`, `FE_API_HEADER_READ_TIMEOUT_SECS`,
    /// `FE_API_MAX_CONNECTIONS`, `FE_API_METRICS_BIND` (`IP:puerto` o
    /// `nombre:puerto`; en el compose, un alias que solo existe en la red
    /// backend, así `/metrics` no escucha en la interfaz de frontend).
    pub fn desde<F>(buscar: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();
        if let Some(v) = buscar("FE_API_BIND") {
            cfg.bind = v
                .parse()
                .map_err(|_| "FE_API_BIND no es una IP válida".to_string())?;
        }
        if let Some(v) = buscar("FE_API_PORT") {
            cfg.puerto = v
                .parse()
                .map_err(|_| "FE_API_PORT no es un puerto válido".to_string())?;
        }
        if let Some(v) = buscar("FE_API_BODY_LIMIT_BYTES") {
            cfg.limite_cuerpo = v
                .parse()
                .map_err(|_| "FE_API_BODY_LIMIT_BYTES no es un entero válido".to_string())?;
        }
        if let Some(v) = buscar("FE_API_REQUEST_TIMEOUT_SECS") {
            cfg.timeout = segundos_positivos("FE_API_REQUEST_TIMEOUT_SECS", &v)?;
        }
        if let Some(v) = buscar("FE_API_HEADER_READ_TIMEOUT_SECS") {
            cfg.timeout_cabeceras = segundos_positivos("FE_API_HEADER_READ_TIMEOUT_SECS", &v)?;
        }
        if let Some(v) = buscar("FE_API_MAX_CONNECTIONS") {
            cfg.max_conexiones = match v.parse::<usize>() {
                Ok(0) | Err(_) => {
                    return Err("FE_API_MAX_CONNECTIONS debe ser un entero mayor que 0".into());
                }
                Ok(n) => n,
            };
        }
        if let Some(v) = buscar("FE_API_METRICS_BIND").filter(|v| !v.is_empty()) {
            let valido = v.rsplit_once(':').is_some_and(|(h, p)| {
                !h.is_empty()
                    && p.parse::<u16>().is_ok()
                    && h.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            });
            if !valido {
                return Err("FE_API_METRICS_BIND debe ser IP:puerto o nombre:puerto".into());
            }
            cfg.metricas = Some(v);
        }
        Ok(cfg)
    }

    /// Lee la configuración del entorno del proceso.
    pub fn desde_entorno() -> Result<Self, String> {
        Self::desde(|k| std::env::var(k).ok())
    }

    /// Dirección de escucha.
    pub fn direccion(&self) -> SocketAddr {
        SocketAddr::new(self.bind, self.puerto)
    }

    /// Dirección que usa `--healthcheck`: la IP de `FE_API_BIND` si es
    /// concreta; `127.0.0.1` si es `0.0.0.0` o `::`.
    pub fn destino_healthcheck(&self) -> SocketAddr {
        let ip = if self.bind.is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            self.bind
        };
        SocketAddr::new(ip, self.puerto)
    }
}

/// Estado compartido de la aplicación.
#[derive(Debug, Clone, Default)]
pub struct Estado {
    listo: Arc<AtomicBool>,
    /// Servicios de `/v1` (`None`: solo `/health` y `/ready`).
    pub servicios: Option<Arc<Servicios>>,
    /// Métricas del proceso.
    pub metricas: Arc<Metricas>,
}

impl Estado {
    /// Estado con servicios.
    #[must_use]
    pub fn con_servicios(servicios: Servicios) -> Self {
        Self {
            servicios: Some(Arc::new(servicios)),
            ..Self::default()
        }
    }

    /// Marca si el servicio acepta tráfico (`/ready`).
    pub fn marcar_listo(&self, listo: bool) {
        self.listo.store(listo, Ordering::SeqCst);
    }

    /// Indica si el servicio acepta tráfico.
    pub fn esta_listo(&self) -> bool {
        self.listo.load(Ordering::SeqCst)
    }
}

/// Construye el router de la API con sus capas de seguridad.
pub fn router(cfg: &Config, estado: Estado) -> Router {
    let v1 = Router::new()
        .route("/v1/facturas", post(emision::crear_factura))
        .route("/v1/notas-credito", post(emision::crear_nota_credito))
        .route("/v1/notas-debito", post(emision::crear_nota_debito))
        .route("/v1/documentos/{id}", get(consultas::consultar))
        .route("/v1/documentos/{id}/xml", get(consultas::descargar_xml))
        .route("/v1/documentos/{id}/pdf", get(consultas::descargar_pdf))
        .route(
            "/v1/documentos/{id}/transcripcion",
            post(emision::volver_a_transcribir),
        )
        .route(
            "/v1/documentos/{id}/attached",
            get(consultas::descargar_attached),
        )
        .route(
            "/v1/documentos/{id}/eventos-recibidos",
            post(recepcion::registrar_evento_recibido),
        )
        .route(
            "/v1/contingencia",
            get(contingencia::consultar).post(contingencia::activar),
        )
        .route(
            "/v1/contingencia/restablecer",
            post(contingencia::restablecer),
        )
        .route("/v1/recepcion", post(recepcion::recibir))
        .route("/v1/recepcion/{id}", get(recepcion::consultar))
        .route("/v1/recepcion/{id}/eventos", post(recepcion::emitir_evento))
        .route_layer(middleware::from_fn_with_state(estado.clone(), autenticar));
    let metricas = Arc::clone(&estado.metricas);
    capas_con(
        Router::new()
            .route("/health", get(health))
            .route("/ready", get(ready))
            .merge(v1)
            .with_state(estado),
        cfg,
        metricas,
    )
}

/// Router de `/metrics` para el listener interno.
pub fn router_metricas(estado: Estado) -> Router {
    Router::new()
        .route("/metrics", get(exponer_metricas))
        .with_state(estado)
}

/// Aplica a un router las capas comunes: timeout de atención (503), límite
/// de tamaño de cuerpo (413), errores uniformes y observabilidad.
pub fn capas(rutas: Router, cfg: &Config) -> Router {
    capas_con(rutas, cfg, Arc::new(Metricas::default()))
}

fn capas_con(rutas: Router, cfg: &Config, metricas: Arc<Metricas>) -> Router {
    rutas
        .layer(TimeoutLayer::with_status_code(ESTADO_TIMEOUT, cfg.timeout))
        .layer(RequestBodyLimitLayer::new(cfg.limite_cuerpo))
        .layer(middleware::from_fn(problema::uniformar))
        .layer(middleware::map_response(cabeceras_de_seguridad))
        .layer(middleware::from_fn_with_state(
            metricas,
            observabilidad::observar,
        ))
}

/// Las respuestas llevan datos personales y tributarios: ningún proxy ni
/// navegador debe guardarlas ni adivinar su tipo.
async fn cabeceras_de_seguridad(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

/// Autenticación y límite de tasa de `/v1`.
async fn autenticar(State(estado): State<Estado>, mut req: Request, next: Next) -> Response {
    let Some(s) = estado.servicios.as_deref() else {
        return ErrorApi::NoDisponible("servicio sin base de datos configurada").into_response();
    };
    let cliente = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(autenticacion::token_bearer)
        .and_then(|t| s.claves.verificar(t));
    match cliente {
        Some(c) => {
            if let Err(segundos) = s.limitador.permitir(&c.id) {
                tracing::warn!(cliente = %c.id, "límite de tasa");
                return ErrorApi::DemasiadasPeticiones(segundos).into_response();
            }
            req.extensions_mut().insert(c);
            next.run(req).await
        }
        None => {
            // Contra fuerza bruta: límite por IP de origen (la IP no se
            // registra en el log).
            let origen = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map_or_else(|| "desconocido".to_owned(), |c| c.0.ip().to_string());
            if let Err(segundos) = s.limitador_anonimo.permitir(&origen) {
                return ErrorApi::DemasiadasPeticiones(segundos).into_response();
            }
            tracing::warn!("credencial ausente o inválida");
            ErrorApi::NoAutenticado.into_response()
        }
    }
}

async fn exponer_metricas(State(estado): State<Estado>) -> Response {
    let texto = estado
        .metricas
        .exponer(estado.servicios.as_deref().map(|s| &s.lecturas))
        .await;
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        texto,
    )
        .into_response()
}

async fn health() -> &'static str {
    "ok"
}

async fn ready(State(estado): State<Estado>) -> (StatusCode, &'static str) {
    if !estado.esta_listo() {
        return (StatusCode::SERVICE_UNAVAILABLE, "not ready");
    }
    if let Some(s) = estado.servicios.as_deref() {
        match tokio::time::timeout(Duration::from_secs(2), s.lecturas.verificar_esquema()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "base no lista");
                return (StatusCode::SERVICE_UNAVAILABLE, "not ready");
            }
            Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "not ready"),
        }
    }
    (StatusCode::OK, "ready")
}

/// Sirve `app` en `listener` con HTTP/1.1 hasta que `apagado` se completa.
///
/// Se usa el `Builder` de `hyper` directamente (y no `axum::serve`) porque
/// `axum::serve` no expone `header_read_timeout`: con él, una conexión que no
/// termina de enviar sus cabeceras a tiempo se cierra (defensa contra
/// slowloris). Al apagar deja de aceptar conexiones y espera hasta
/// [`GRACIA_APAGADO`] a que terminen las peticiones en curso.
pub async fn servir<F>(
    listener: TcpListener,
    app: Router,
    cfg: &Config,
    apagado: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(cfg.timeout_cabeceras)
        .keep_alive(true);

    let graceful = GracefulShutdown::new();
    let permisos = Arc::new(Semaphore::new(cfg.max_conexiones.max(1)));
    tokio::pin!(apagado);
    loop {
        // Tope de conexiones: sin permiso no se acepta (la conexión espera en
        // la cola del kernel).
        let permiso = tokio::select! {
            () = &mut apagado => break,
            p = Arc::clone(&permisos).acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let aceptada = tokio::select! {
            () = &mut apagado => break,
            a = listener.accept() => a,
        };
        let (stream, origen) = match aceptada {
            Ok(par) => par,
            Err(e) => {
                // p. ej. EMFILE: no tumbar el servidor, esperar un poco.
                tracing::warn!(error = %e, "error aceptando conexión");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let servicio = tower::ServiceBuilder::new()
            .map_request(move |mut r: hyper::Request<hyper::body::Incoming>| {
                r.extensions_mut().insert(ConnectInfo(origen));
                r
            })
            .service(app.clone());
        let conexion = graceful
            .watch(http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(servicio)));
        tokio::spawn(async move {
            let _permiso = permiso;
            if let Err(e) = conexion.await {
                tracing::debug!(error = %e, "conexión terminada con error");
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(GRACIA_APAGADO, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("se agotó la gracia de apagado con conexiones abiertas");
    }
    Ok(())
}

/// Verificación de salud usada por `fe-api --healthcheck` (la imagen
/// distroless no trae `curl`). Hace `GET /health` contra `destino` y
/// devuelve `Ok(())` si la respuesta es 200.
pub async fn healthcheck(destino: SocketAddr, limite: Duration) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let intento = async {
        let mut conn = tokio::net::TcpStream::connect(destino)
            .await
            .map_err(|e| format!("conexión fallida: {e}"))?;
        conn.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("escritura fallida: {e}"))?;
        let mut buf = [0u8; 64];
        let mut leidos = 0;
        while leidos < 12 {
            let n = conn
                .read(&mut buf[leidos..])
                .await
                .map_err(|e| format!("lectura fallida: {e}"))?;
            if n == 0 {
                break;
            }
            leidos += n;
        }
        if buf[..leidos].starts_with(b"HTTP/1.1 200") {
            Ok(())
        } else {
            Err("respuesta distinta de 200".to_string())
        }
    };
    tokio::time::timeout(limite, intento)
        .await
        .map_err(|_| "timeout".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    fn app(listo: bool) -> Router {
        let estado = Estado::default();
        estado.marcar_listo(listo);
        router(&Config::default(), estado)
    }

    /// Levanta `servir` en un puerto efímero; devuelve la dirección y un
    /// emisor para apagarlo.
    async fn servidor_real(
        app: Router,
        cfg: Config,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tarea = tokio::spawn(async move {
            servir(listener, app, &cfg, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        (addr, tx, tarea)
    }

    #[tokio::test]
    async fn health_responde_ok() {
        let resp = app(false)
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let cuerpo = to_bytes(resp.into_body(), 64).await.unwrap();
        assert_eq!(&cuerpo[..], b"ok");
    }

    #[tokio::test]
    async fn toda_respuesta_lleva_las_cabeceras_de_seguridad() {
        // 200, 404 de una ruta que no existe y 503 de /v1 sin base.
        for (ruta, estado) in [
            ("/health", StatusCode::OK),
            ("/no-existe", StatusCode::NOT_FOUND),
            ("/v1/contingencia", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let resp = app(true)
                .oneshot(Request::get(ruta).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), estado, "{ruta}");
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store", "{ruta}");
            assert_eq!(
                resp.headers()[header::X_CONTENT_TYPE_OPTIONS],
                "nosniff",
                "{ruta}"
            );
        }
    }

    #[tokio::test]
    async fn ready_depende_del_estado() {
        let resp = app(false)
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let resp = app(true)
            .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rechaza_cuerpo_demasiado_grande() {
        let cfg = Config {
            limite_cuerpo: 8,
            ..Config::default()
        };
        let resp = router(&cfg, Estado::default())
            .oneshot(
                Request::post("/health")
                    .header("content-length", "32")
                    .body(Body::from(vec![b'x'; 32]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test(start_paused = true)]
    async fn handler_lento_recibe_503_por_timeout() {
        let cfg = Config {
            timeout: Duration::from_secs(2),
            ..Config::default()
        };
        let lento = capas(
            Router::new().route(
                "/lento",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    "tarde"
                }),
            ),
            &cfg,
        );
        let resp = lento
            .oneshot(Request::get("/lento").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), ESTADO_TIMEOUT);
    }

    #[tokio::test]
    async fn healthcheck_contra_servidor_real() {
        let (addr, tx, tarea) = servidor_real(app(true), Config::default()).await;
        healthcheck(addr, Duration::from_secs(2)).await.unwrap();
        tx.send(()).unwrap();
        tarea.await.unwrap();
    }

    #[tokio::test]
    async fn cierra_conexion_con_cabeceras_lentas() {
        let cfg = Config {
            timeout_cabeceras: Duration::from_millis(200),
            ..Config::default()
        };
        let (addr, tx, tarea) = servidor_real(app(true), cfg).await;

        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Cabeceras incompletas (sin la línea vacía final), estilo slowloris.
        conn.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let leido = tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut buf)).await;
        // El servidor debe cerrar la conexión antes de 3 s y sin responder 200.
        assert!(leido.is_ok(), "el servidor no cerró la conexión lenta");
        assert!(!buf.starts_with(b"HTTP/1.1 200"));

        tx.send(()).unwrap();
        tarea.await.unwrap();
    }

    #[tokio::test]
    async fn apagado_ordenado_termina_servir() {
        let (addr, tx, tarea) = servidor_real(app(true), Config::default()).await;
        healthcheck(addr, Duration::from_secs(2)).await.unwrap();
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), tarea)
            .await
            .unwrap()
            .unwrap();
        assert!(healthcheck(addr, Duration::from_millis(500)).await.is_err());
    }

    #[test]
    fn config_por_defecto_y_desde_variables() {
        let cfg = Config::desde(|_| None).unwrap();
        assert_eq!(cfg, Config::default());

        let cfg = Config::desde(|k| match k {
            "FE_API_PORT" => Some("9090".into()),
            "FE_API_BODY_LIMIT_BYTES" => Some("2048".into()),
            "FE_API_REQUEST_TIMEOUT_SECS" => Some("3".into()),
            "FE_API_HEADER_READ_TIMEOUT_SECS" => Some("2".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.puerto, 9090);
        assert_eq!(cfg.limite_cuerpo, 2048);
        assert_eq!(cfg.timeout, Duration::from_secs(3));
        assert_eq!(cfg.timeout_cabeceras, Duration::from_secs(2));
    }

    #[test]
    fn config_invalida_se_rechaza() {
        assert!(Config::desde(|k| (k == "FE_API_PORT").then(|| "x".into())).is_err());
        assert!(
            Config::desde(|k| (k == "FE_API_REQUEST_TIMEOUT_SECS").then(|| "0".into())).is_err()
        );
        assert!(
            Config::desde(|k| (k == "FE_API_HEADER_READ_TIMEOUT_SECS").then(|| "0".into()))
                .is_err()
        );
    }

    #[test]
    fn destino_healthcheck_segun_bind() {
        let cfg = Config::default();
        assert_eq!(
            cfg.destino_healthcheck(),
            SocketAddr::from(([127, 0, 0, 1], PUERTO_POR_DEFECTO))
        );

        let cfg = Config::desde(|k| match k {
            "FE_API_BIND" => Some("10.1.2.3".into()),
            "FE_API_PORT" => Some("9000".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            cfg.destino_healthcheck(),
            SocketAddr::from(([10, 1, 2, 3], 9000))
        );

        let cfg = Config::desde(|k| (k == "FE_API_BIND").then(|| "::".into())).unwrap();
        assert_eq!(
            cfg.destino_healthcheck().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }
}
