//! Cliente SOAP 1.2 con WS-Security, TLS con anclas fijadas, semáforo,
//! reintentos y circuit breaker.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use fe_crypto::wss::{OpcionesSobre, VIGENCIA_TIMESTAMP, firmar_sobre};
use fe_crypto::{Ambiente, Certificado, Signer};
use secrecy::{ExposeSecret as _, SecretString};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::anexo::{MAX_NOMBRE_ARCHIVO, MAX_ZIP_BYTES, Metodo, URL_HABILITACION, URL_PRODUCCION};
use crate::documento::DocumentoFirmado;
use crate::error::{ErrorDian, ErrorTransporte};
use crate::resiliencia::{
    CircuitBreaker, ConfigCircuito, EstadoCircuito, PoliticaReintentos, azar,
};
use crate::respuesta::{
    CodigoEstado, EstadoZip, RespuestaDian, RespuestaLote, RespuestaNumeracion, RespuestaXml,
};
use crate::soap::{MAX_RESPUESTA, Respuesta, analizar_respuesta, cuerpo_solicitud};

/// Destino: URL del servicio y ambiente que le corresponde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destino {
    url: String,
    ambiente: Ambiente,
}

const HOST_PRODUCCION: &str = "vpfe.dian.gov.co";
const HOST_HABILITACION: &str = "vpfe-hab.dian.gov.co";

impl Destino {
    /// Habilitación ([`URL_HABILITACION`], ambiente 2).
    #[must_use]
    pub fn habilitacion() -> Self {
        Self {
            url: URL_HABILITACION.to_owned(),
            ambiente: Ambiente::Pruebas,
        }
    }

    /// Producción ([`URL_PRODUCCION`], ambiente 1).
    #[must_use]
    pub fn produccion() -> Self {
        Self {
            url: URL_PRODUCCION.to_owned(),
            ambiente: Ambiente::Produccion,
        }
    }

    /// Destino con otra URL (la que publique el catálogo de participantes,
    /// o el simulador en `127.0.0.1`). Reglas:
    /// - siempre `https://`;
    /// - `vpfe.dian.gov.co` solo con ambiente 1 (producción), y producción
    ///   solo con ese host;
    /// - `vpfe-hab.dian.gov.co`, otro host `*.dian.gov.co` o `127.0.0.1` /
    ///   `localhost` / `::1` (simulador) solo con ambiente 2;
    /// - sin usuario ni contraseña en la URL; en hosts de la DIAN solo el
    ///   puerto 443 (el simulador local usa cualquier puerto).
    ///
    /// # Errors
    /// [`ErrorDian::Configuracion`].
    pub fn nuevo(url: &str, ambiente: Ambiente) -> Result<Self, ErrorDian> {
        let u = reqwest::Url::parse(url).map_err(|_| ErrorDian::Configuracion("URL inválida"))?;
        if u.scheme() != "https" {
            return Err(ErrorDian::Configuracion("la URL debe ser https"));
        }
        let host = u
            .host_str()
            .ok_or(ErrorDian::Configuracion("URL sin host"))?
            .to_ascii_lowercase();
        if !u.username().is_empty() || u.password().is_some() {
            return Err(ErrorDian::Configuracion(
                "la URL no puede llevar usuario ni contraseña",
            ));
        }
        let local = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1");
        let dian = host.ends_with(".dian.gov.co");
        // `port()` es `None` si es el de omisión (443 en https).
        if !local && u.port().is_some_and(|p| p != 443) {
            return Err(ErrorDian::Configuracion(
                "los servicios de la DIAN usan el puerto 443",
            ));
        }
        let valido = match ambiente {
            Ambiente::Produccion => host == HOST_PRODUCCION,
            Ambiente::Pruebas => host != HOST_PRODUCCION && (dian || local),
        };
        if !valido {
            return Err(ErrorDian::Configuracion(
                "la URL no corresponde al ambiente (producción solo vpfe.dian.gov.co; habilitación *.dian.gov.co o el simulador local)",
            ));
        }
        Ok(Self {
            url: u.to_string(),
            ambiente,
        })
    }

    /// URL (también va en `wsa:To`).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Ambiente (`ProfileExecutionID` que deben traer los documentos).
    #[must_use]
    pub fn ambiente(&self) -> Ambiente {
        self.ambiente
    }

    /// `true` si es el host de habilitación de la DIAN.
    #[must_use]
    pub fn es_habilitacion_dian(&self) -> bool {
        reqwest::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|h| h == HOST_HABILITACION)
    }
}

/// Configuración del cliente.
#[derive(Debug, Clone)]
pub struct ConfigCliente {
    /// Destino.
    pub destino: Destino,
    /// Anclas TLS: los **únicos** certificados raíz aceptados para el
    /// servidor (la CA de la DIAN en producción). El almacén del sistema no
    /// se usa nunca. No puede estar vacía.
    pub anclas_tls: Vec<Certificado>,
    /// Tiempo máximo para conectar (TCP + TLS).
    pub timeout_conexion: Duration,
    /// Tiempo máximo de cada solicitud completa.
    pub timeout_solicitud: Duration,
    /// Cierre de conexiones ociosas del pool keep-alive.
    pub ocioso: Duration,
    /// Conexiones ociosas por host en el pool.
    pub conexiones_por_host: usize,
    /// Solicitudes simultáneas máximas hacia la DIAN (semáforo).
    pub concurrencia: usize,
    /// Reintentos ante errores transitorios.
    pub reintentos: PoliticaReintentos,
    /// Circuit breaker.
    pub circuito: ConfigCircuito,
    /// Vigencia del `wsu:Timestamp` del sobre.
    pub vigencia_timestamp: Duration,
    /// `SendBillSync`/`SendEventUpdateStatus` sin respuesta: espera entre
    /// consultas de `GetStatus` antes de decidir si se reenvía.
    pub espera_verificacion: Duration,
    /// `SendBillSync`/`SendEventUpdateStatus` sin respuesta: consultas de
    /// `GetStatus` (espaciadas por `espera_verificacion`) que deben dar
    /// "no encontrado" para reenviar. Mínimo 1.
    pub consultas_verificacion: u32,
    /// TLS mutuo (anexo pág. 323): presenta el certificado de firma como
    /// certificado de cliente. Apagado por defecto; solo TLS 1.2 y solo con
    /// firmadores locales (`.p12`), ver [`crate::tls`].
    pub tls_mutuo: bool,
}

impl ConfigCliente {
    /// Configuración con valores por defecto: conexión 10 s, solicitud
    /// 60 s, pool 90 s / 8 por host, 4 simultáneas, 4 intentos (0,5 s a
    /// 30 s), circuito de 5 fallos / 30 s, `Timestamp` de 60 s; antes de
    /// reenviar un envío síncrono sin respuesta, 3 consultas cada 5 s.
    #[must_use]
    pub fn nueva(destino: Destino, anclas_tls: Vec<Certificado>) -> Self {
        Self {
            destino,
            anclas_tls,
            timeout_conexion: Duration::from_secs(10),
            timeout_solicitud: Duration::from_secs(60),
            ocioso: Duration::from_secs(90),
            conexiones_por_host: 8,
            concurrencia: 4,
            reintentos: PoliticaReintentos::default(),
            circuito: ConfigCircuito::default(),
            vigencia_timestamp: VIGENCIA_TIMESTAMP,
            espera_verificacion: Duration::from_secs(5),
            consultas_verificacion: 3,
            tls_mutuo: false,
        }
    }
}

/// Resultado de un intento.
enum Fallo {
    /// Error de transporte (decide el llamador si reintenta).
    Transporte(ErrorTransporte),
    /// Error definitivo (no se reintenta).
    Definitivo(ErrorDian),
}

/// Resultado de verificar un envío síncrono sin respuesta.
enum Recepcion {
    /// Todas las consultas dieron "no encontrado".
    NoLlego,
    /// La DIAN lo conoce pero sigue procesando.
    EnProceso,
    /// Estado final (aceptado o rechazado).
    Final(RespuestaDian),
}

/// Cliente de los servicios web de la DIAN.
pub struct ClienteDian {
    http: reqwest::Client,
    config: ConfigCliente,
    firmador: Arc<dyn Signer>,
    semaforo: Arc<Semaphore>,
    circuito: CircuitBreaker,
}

impl std::fmt::Debug for ClienteDian {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClienteDian")
            .field("destino", &self.config.destino)
            .finish_non_exhaustive()
    }
}

fn clasificar(e: &reqwest::Error) -> ErrorTransporte {
    if e.is_connect() {
        ErrorTransporte::Conexion
    } else if e.is_timeout() {
        ErrorTransporte::Timeout
    } else {
        ErrorTransporte::Cuerpo
    }
}

fn es_fault(cuerpo: &[u8]) -> bool {
    let fin = cuerpo.len().min(64 * 1024);
    cuerpo
        .get(..fin)
        .is_some_and(|c| c.windows(6).any(|w| w == b":Fault" || w == b"<Fault"))
}

fn nombre_zip_valido(n: &str) -> bool {
    n.len() <= MAX_NOMBRE_ARCHIVO
        && n.ends_with(".zip")
        && !n.contains("..")
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl ClienteDian {
    /// Crea el cliente (no se conecta todavía).
    ///
    /// # Errors
    /// [`ErrorDian::Configuracion`] si no hay anclas TLS, la concurrencia es
    /// cero o el cliente HTTP no se puede construir.
    pub fn nuevo(config: ConfigCliente, firmador: Arc<dyn Signer>) -> Result<Self, ErrorDian> {
        if config.anclas_tls.is_empty() {
            return Err(ErrorDian::Configuracion(
                "faltan las anclas TLS (CA de la DIAN): no se usa el almacén del sistema",
            ));
        }
        if config.concurrencia == 0 || config.reintentos.max_intentos == 0 {
            return Err(ErrorDian::Configuracion(
                "concurrencia e intentos deben ser mayores que cero",
            ));
        }
        let certs = config
            .anclas_tls
            .iter()
            .map(|c| reqwest::Certificate::from_der(c.der()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ErrorDian::Configuracion("ancla TLS inválida"))?;
        let constructor = reqwest::Client::builder();
        let constructor = if config.tls_mutuo {
            // Configuración rustls propia: mismas anclas fijadas, TLS 1.2 y
            // certificado de cliente delegado en el firmador.
            drop(certs);
            constructor.tls_backend_preconfigured(crate::tls::config_mutuo(
                &config.anclas_tls,
                Arc::clone(&firmador),
            )?)
        } else {
            constructor
                .tls_certs_only(certs)
                .tls_version_min(reqwest::tls::Version::TLS_1_2)
        };
        let http = constructor
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.timeout_conexion)
            .timeout(config.timeout_solicitud)
            .pool_idle_timeout(config.ocioso)
            .pool_max_idle_per_host(config.conexiones_por_host)
            .tcp_keepalive(Duration::from_secs(60))
            .user_agent(concat!("fe-dian/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ErrorDian::Configuracion("no se pudo crear el cliente HTTP"))?;
        Ok(Self {
            http,
            semaforo: Arc::new(Semaphore::new(config.concurrencia)),
            circuito: CircuitBreaker::nuevo(config.circuito),
            config,
            firmador,
        })
    }

    /// Destino configurado.
    #[must_use]
    pub fn destino(&self) -> &Destino {
        &self.config.destino
    }

    /// Estado del circuit breaker.
    #[must_use]
    pub fn estado_circuito(&self) -> EstadoCircuito {
        self.circuito.estado()
    }

    /// Un intento: firma el sobre, pasa por el semáforo y el circuito, y
    /// envía. El sobre se firma en cada intento (`Timestamp` fresco).
    async fn intento(
        &self,
        metodo: Metodo,
        cuerpo: Arc<Zeroizing<Vec<u8>>>,
    ) -> Result<Zeroizing<Vec<u8>>, Fallo> {
        let _permiso = self
            .semaforo
            .acquire()
            .await
            .map_err(|_| Fallo::Definitivo(ErrorDian::Tarea))?;
        let op = OpcionesSobre {
            accion: metodo.accion(),
            para: self.config.destino.url().to_owned(),
            instante: OffsetDateTime::now_utc(),
            vigencia: self.config.vigencia_timestamp,
            id: None,
        };
        let firmador = Arc::clone(&self.firmador);
        let sobre = tokio::task::spawn_blocking(move || {
            firmar_sobre(cuerpo.as_slice(), firmador.as_ref(), &op)
        })
        .await
        .map_err(|_| Fallo::Definitivo(ErrorDian::Tarea))?
        .map_err(|e| Fallo::Definitivo(ErrorDian::Firma(e)))?;
        // Guarda RAII: si este future se cancela antes de informar el
        // resultado, el intento cuenta como fallo (no traba el semiabierto).
        let Some(permiso) = self.circuito.permitir() else {
            return Err(Fallo::Definitivo(ErrorDian::CircuitoAbierto));
        };
        let tipo = format!(
            "application/soap+xml; charset=utf-8; action=\"{}\"",
            metodo.accion()
        );
        let resp = match self
            .http
            .post(self.config.destino.url())
            .header(reqwest::header::CONTENT_TYPE, tipo)
            .body(sobre)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                permiso.fallo();
                return Err(Fallo::Transporte(clasificar(&e)));
            }
        };
        let estado = resp.status().as_u16();
        let cuerpo = match leer_limitado(resp).await {
            Ok(c) => c,
            Err(Fallo::Transporte(t)) => {
                permiso.fallo();
                return Err(Fallo::Transporte(t));
            }
            Err(otro) => {
                permiso.exito();
                return Err(otro);
            }
        };
        if estado == 200 {
            permiso.exito();
            return Ok(cuerpo);
        }
        if es_fault(&cuerpo) {
            // El servicio respondió (SOAP Fault): definitivo.
            permiso.exito();
            return match analizar_respuesta(metodo, &cuerpo) {
                Err(e @ ErrorDian::SoapFault { .. }) => Err(Fallo::Definitivo(e)),
                _ => Err(Fallo::Definitivo(ErrorDian::Respuesta(
                    "SOAP Fault ilegible",
                ))),
            };
        }
        if estado >= 500 {
            permiso.fallo();
            return Err(Fallo::Transporte(ErrorTransporte::Http { estado }));
        }
        permiso.exito();
        Err(Fallo::Definitivo(ErrorDian::Transporte {
            metodo,
            error: ErrorTransporte::Http { estado },
            intentos: 1,
        }))
    }

    async fn analizar(metodo: Metodo, cuerpo: Zeroizing<Vec<u8>>) -> Result<Respuesta, ErrorDian> {
        tokio::task::spawn_blocking(move || analizar_respuesta(metodo, &cuerpo))
            .await
            .map_err(|_| ErrorDian::Tarea)?
    }

    async fn esperar_reintento(&self, metodo: Metodo, n: u32, error: ErrorTransporte) {
        let espera = self.config.reintentos.espera(n, azar());
        warn!(
            metodo = metodo.nombre(),
            intento = n,
            codigo = %error.codigo(),
            espera_ms = u64::try_from(espera.as_millis()).unwrap_or(u64::MAX),
            "error transitorio, se reintenta"
        );
        tokio::time::sleep(espera).await;
    }

    /// Consulta idempotente: reintenta todo error transitorio.
    async fn consulta(&self, metodo: Metodo, cuerpo: Vec<u8>) -> Result<Respuesta, ErrorDian> {
        let cuerpo = Arc::new(Zeroizing::new(cuerpo));
        let max = self.config.reintentos.max_intentos;
        let mut n: u32 = 0;
        loop {
            n = n.saturating_add(1);
            match self.intento(metodo, Arc::clone(&cuerpo)).await {
                Ok(b) => return Self::analizar(metodo, b).await,
                Err(Fallo::Definitivo(e)) => return Err(e),
                Err(Fallo::Transporte(t)) => {
                    if !t.es_transitorio() || n >= max {
                        return Err(ErrorDian::Transporte {
                            metodo,
                            error: t,
                            intentos: n,
                        });
                    }
                    self.esperar_reintento(metodo, n, t).await;
                }
            }
        }
    }

    /// Envío. Reglas de idempotencia:
    /// - si la conexión no se estableció, nada llegó: se reintenta;
    /// - **asíncrono** (`SendBillAsync`, `SendTestSetAsync`) que pudo llegar
    ///   (timeout o 5xx después de enviar): **nunca** se reenvía. La DIAN
    ///   encola el lote (anexo págs. 326 y 330) y `GetStatus` puede dar 90
    ///   durante un rato aunque haya llegado; se devuelve
    ///   [`ErrorDian::EnvioIncierto`] y el llamador reconcilia por CUFE;
    /// - **síncrono** que pudo llegar: `consultas_verificacion` consultas de
    ///   `GetStatus` espaciadas; solo si todas dan "no encontrado" se
    ///   reenvía;
    /// - si la respuesta a un reintento es "documento procesado
    ///   anteriormente" (regla 90), se devuelve el estado de `GetStatus`.
    async fn envio(
        &self,
        metodo: Metodo,
        cuerpo: Vec<u8>,
        cufes: &[String],
    ) -> Result<Respuesta, ErrorDian> {
        let cuerpo = Arc::new(Zeroizing::new(cuerpo));
        let max = self.config.reintentos.max_intentos;
        let asincrono = matches!(metodo, Metodo::SendBillAsync | Metodo::SendTestSetAsync);
        let mut n: u32 = 0;
        loop {
            n = n.saturating_add(1);
            let t = match self.intento(metodo, Arc::clone(&cuerpo)).await {
                Ok(b) => {
                    let r = Self::analizar(metodo, b).await?;
                    return self.resolver_duplicado(metodo, n, r, cufes).await;
                }
                Err(Fallo::Definitivo(e)) => return Err(e),
                Err(Fallo::Transporte(t)) => t,
            };
            let agotado = n >= max;
            if t.no_enviado() {
                if agotado {
                    return Err(ErrorDian::Transporte {
                        metodo,
                        error: t,
                        intentos: n,
                    });
                }
                self.esperar_reintento(metodo, n, t).await;
                continue;
            }
            if asincrono {
                warn!(
                    metodo = metodo.nombre(),
                    intento = n,
                    codigo = %t.codigo(),
                    "lote sin respuesta; no se reenvía (reconciliar por CUFE)"
                );
                return Err(ErrorDian::EnvioIncierto { metodo, error: t });
            }
            warn!(
                metodo = metodo.nombre(),
                intento = n,
                codigo = %t.codigo(),
                "envío sin respuesta; se verifica con GetStatus antes de reenviar"
            );
            match self.verificar_recepcion(cufes).await {
                Err(_) => return Err(ErrorDian::EnvioIncierto { metodo, error: t }),
                Ok(Recepcion::NoLlego) => {
                    if agotado {
                        return Err(ErrorDian::Transporte {
                            metodo,
                            error: t,
                            intentos: n,
                        });
                    }
                    info!(
                        metodo = metodo.nombre(),
                        "la DIAN no conoce el documento; se reenvía"
                    );
                    self.esperar_reintento(metodo, n, t).await;
                }
                Ok(Recepcion::Final(r)) => return Ok(Respuesta::Dian(r)),
                Ok(Recepcion::EnProceso) => {
                    return Err(ErrorDian::EnvioRecibidoSinRespuesta {
                        metodo,
                        recibidos: cufes.to_vec(),
                    });
                }
            }
        }
    }

    /// Regla 90 en la respuesta a un reintento: el primer intento sí llegó.
    /// Se devuelve el estado real del documento (`GetStatus`).
    async fn resolver_duplicado(
        &self,
        metodo: Metodo,
        intento: u32,
        r: Respuesta,
        cufes: &[String],
    ) -> Result<Respuesta, ErrorDian> {
        match (&r, cufes) {
            (Respuesta::Dian(d), [cufe]) if intento > 1 && d.es_duplicado() => {
                info!(
                    metodo = metodo.nombre(),
                    cufe = cufe.as_str(),
                    estado = "duplicado",
                    codigo = "90",
                    "el reenvío es un duplicado; se consulta el original"
                );
                Ok(Respuesta::Dian(self.get_status_crudo(cufe).await?))
            }
            _ => Ok(r),
        }
    }

    /// `GetStatus` del único documento de un envío síncrono, hasta
    /// `consultas_verificacion` veces.
    async fn verificar_recepcion(&self, cufes: &[String]) -> Result<Recepcion, ErrorDian> {
        let [cufe] = cufes else {
            return Err(ErrorDian::Documento("se espera un solo documento"));
        };
        let veces = self.config.consultas_verificacion.max(1);
        let mut en_proceso = false;
        for _ in 0..veces {
            tokio::time::sleep(self.config.espera_verificacion).await;
            let r = self.get_status_crudo(cufe).await?;
            match r.codigo {
                CodigoEstado::TrackIdNoEncontrado | CodigoEstado::NsuNoEncontrado => {}
                CodigoEstado::EnProceso => en_proceso = true,
                _ => return Ok(Recepcion::Final(r)),
            }
        }
        Ok(if en_proceso {
            Recepcion::EnProceso
        } else {
            Recepcion::NoLlego
        })
    }

    fn validar_documentos(
        &self,
        metodo: Metodo,
        docs: &[&DocumentoFirmado],
    ) -> Result<(), ErrorDian> {
        if docs.is_empty() {
            return Err(ErrorDian::Documento("no hay documentos para enviar"));
        }
        if docs.len() > metodo.max_documentos() {
            return Err(ErrorDian::Limite("demasiados documentos para el método"));
        }
        let destino = self.config.destino.ambiente();
        for d in docs {
            if d.ambiente() != destino {
                return Err(ErrorDian::AmbienteInconsistente {
                    documento: d.ambiente(),
                    destino,
                });
            }
        }
        Ok(())
    }

    /// ZIP + Base64 en el pool bloqueante.
    async fn zip_base64(docs: &[&DocumentoFirmado]) -> Result<Zeroizing<String>, ErrorDian> {
        let entradas: Vec<(String, Vec<u8>)> = docs
            .iter()
            .map(|d| (d.nombre().to_owned(), d.xml().to_vec()))
            .collect();
        tokio::task::spawn_blocking(move || {
            let refs: Vec<(&str, &[u8])> = entradas
                .iter()
                .map(|(n, x)| (n.as_str(), x.as_slice()))
                .collect();
            let z = crate::zip::empaquetar(&refs)?;
            if z.len() > MAX_ZIP_BYTES {
                return Err(ErrorDian::Limite("ZIP demasiado grande para un sobre"));
            }
            Ok(Zeroizing::new(B64.encode(z)))
        })
        .await
        .map_err(|_| ErrorDian::Tarea)?
    }

    fn log_dian(metodo: Metodo, nit: &str, r: &RespuestaDian) {
        info!(
            metodo = metodo.nombre(),
            cufe = r.clave_documento.as_deref().unwrap_or_default(),
            nit_emisor = nit,
            estado = r.codigo_texto.as_str(),
            codigo = %r.reglas_rechazo().join(","),
            "respuesta DIAN"
        );
    }

    /// Clasifica la respuesta de un documento: aceptado, rechazado,
    /// procesando o no encontrado.
    fn clasificar_dian(r: RespuestaDian) -> Result<RespuestaDian, ErrorDian> {
        match &r.codigo {
            _ if r.aceptado() => Ok(r),
            CodigoEstado::EnProceso => Err(ErrorDian::Procesando),
            CodigoEstado::TrackIdNoEncontrado | CodigoEstado::NsuNoEncontrado => {
                Err(ErrorDian::NoEncontrado {
                    codigo: r.codigo_texto,
                })
            }
            _ => Err(ErrorDian::Rechazado(Box::new(r))),
        }
    }

    /// `SendBillSync` (§7.10): un documento, respuesta síncrona.
    ///
    /// # Errors
    /// [`ErrorDian::Rechazado`] con las reglas y el `ApplicationResponse`;
    /// [`ErrorDian::AmbienteInconsistente`]; errores de transporte, SOAP
    /// Fault, [`ErrorDian::EnvioRecibidoSinRespuesta`] o
    /// [`ErrorDian::EnvioIncierto`].
    pub async fn send_bill_sync(
        &self,
        doc: &DocumentoFirmado,
        nombre_zip: &str,
    ) -> Result<RespuestaDian, ErrorDian> {
        let metodo = Metodo::SendBillSync;
        let r = self
            .enviar_documentos(metodo, &[doc], Some(nombre_zip), None)
            .await?;
        let Respuesta::Dian(r) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        Self::log_dian(metodo, doc.nit_emisor(), &r);
        Self::clasificar_dian(r)
    }

    /// `SendBillAsync` (§7.8): hasta 50 documentos; devuelve el `ZipKey`.
    ///
    /// # Errors
    /// Como [`ClienteDian::send_bill_sync`].
    pub async fn send_bill_async(
        &self,
        docs: &[DocumentoFirmado],
        nombre_zip: &str,
    ) -> Result<RespuestaLote, ErrorDian> {
        let refs: Vec<&DocumentoFirmado> = docs.iter().collect();
        self.lote(Metodo::SendBillAsync, &refs, nombre_zip, None)
            .await
    }

    /// `SendTestSetAsync` (§7.9): documentos del set de pruebas; solo en
    /// habilitación (ambiente 2).
    ///
    /// # Errors
    /// [`ErrorDian::MetodoNoDisponible`] si el destino es producción; los
    /// demás como [`ClienteDian::send_bill_sync`].
    pub async fn send_test_set_async(
        &self,
        docs: &[DocumentoFirmado],
        nombre_zip: &str,
        test_set_id: &SecretString,
    ) -> Result<RespuestaLote, ErrorDian> {
        let metodo = Metodo::SendTestSetAsync;
        if self.config.destino.ambiente() != Ambiente::Pruebas {
            return Err(ErrorDian::MetodoNoDisponible { metodo });
        }
        let id = test_set_id.expose_secret();
        if id.is_empty()
            || id.len() > 36
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ErrorDian::Configuracion("TestSetId inválido"));
        }
        let refs: Vec<&DocumentoFirmado> = docs.iter().collect();
        self.lote(metodo, &refs, nombre_zip, Some(test_set_id))
            .await
    }

    async fn lote(
        &self,
        metodo: Metodo,
        docs: &[&DocumentoFirmado],
        nombre_zip: &str,
        test_set_id: Option<&SecretString>,
    ) -> Result<RespuestaLote, ErrorDian> {
        let r = self
            .enviar_documentos(metodo, docs, Some(nombre_zip), test_set_id)
            .await?;
        let Respuesta::Lote(l) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        let nit = docs.first().map(|d| d.nit_emisor()).unwrap_or_default();
        info!(
            metodo = metodo.nombre(),
            nit_emisor = nit,
            estado = if l.zip_key.is_some() {
                "recibido"
            } else {
                "sin-zipkey"
            },
            codigo = l.errores.len(),
            "respuesta DIAN"
        );
        Ok(l)
    }

    async fn enviar_documentos(
        &self,
        metodo: Metodo,
        docs: &[&DocumentoFirmado],
        nombre_zip: Option<&str>,
        test_set_id: Option<&SecretString>,
    ) -> Result<Respuesta, ErrorDian> {
        self.validar_documentos(metodo, docs)?;
        if let Some(n) = nombre_zip
            && !nombre_zip_valido(n)
        {
            return Err(ErrorDian::Documento("nombre del ZIP inválido"));
        }
        let b64 = Self::zip_base64(docs).await?;
        let mut params: Vec<(&str, &str)> = Vec::with_capacity(3);
        if let Some(n) = nombre_zip {
            params.push(("fileName", n));
        }
        params.push(("contentFile", b64.as_str()));
        if let Some(t) = test_set_id {
            params.push(("testSetId", t.expose_secret()));
        }
        let cuerpo = cuerpo_solicitud(metodo, &params);
        drop(b64);
        let cufes: Vec<String> = docs.iter().map(|d| d.cufe().to_owned()).collect();
        for d in docs {
            info!(
                metodo = metodo.nombre(),
                cufe = d.cufe(),
                nit_emisor = d.nit_emisor(),
                estado = "enviando",
                "envío a la DIAN"
            );
        }
        self.envio(metodo, cuerpo, &cufes).await
    }

    /// `SendEventUpdateStatus` (§7.13): un `ApplicationResponse` (evento).
    ///
    /// # Errors
    /// Como [`ClienteDian::send_bill_sync`].
    pub async fn send_event_update_status(
        &self,
        evento: &DocumentoFirmado,
    ) -> Result<RespuestaDian, ErrorDian> {
        let metodo = Metodo::SendEventUpdateStatus;
        if evento.clase() != crate::documento::ClaseDocumento::Evento {
            return Err(ErrorDian::Documento("se espera un ApplicationResponse"));
        }
        let r = self
            .enviar_documentos(metodo, &[evento], None, None)
            .await?;
        let Respuesta::Dian(r) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        Self::log_dian(metodo, evento.nit_emisor(), &r);
        Self::clasificar_dian(r)
    }

    fn validar_track(track_id: &str) -> Result<(), ErrorDian> {
        let ok = !track_id.is_empty()
            && track_id.len() <= 128
            && track_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if ok {
            Ok(())
        } else {
            Err(ErrorDian::Documento("trackId inválido"))
        }
    }

    async fn get_status_crudo(&self, track_id: &str) -> Result<RespuestaDian, ErrorDian> {
        Self::validar_track(track_id)?;
        let metodo = Metodo::GetStatus;
        let r = self
            .consulta(metodo, cuerpo_solicitud(metodo, &[("trackId", track_id)]))
            .await?;
        let Respuesta::Dian(r) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        Self::log_dian(metodo, "", &r);
        Ok(r)
    }

    /// `GetStatus` (§7.11) por CUFE/CUDE o TrackId.
    ///
    /// # Errors
    /// [`ErrorDian::Rechazado`], [`ErrorDian::Procesando`],
    /// [`ErrorDian::NoEncontrado`] o errores de transporte.
    pub async fn get_status(&self, track_id: &str) -> Result<RespuestaDian, ErrorDian> {
        Self::clasificar_dian(self.get_status_crudo(track_id).await?)
    }

    /// `GetStatusZip` (§7.12) por `ZipKey`. Los documentos rechazados
    /// vienen dentro de [`EstadoZip::Terminado`] (cada uno con su
    /// `StatusCode` y reglas).
    ///
    /// # Errors
    /// [`ErrorDian::NoEncontrado`] si la DIAN no conoce el `ZipKey`, o
    /// errores de transporte.
    pub async fn get_status_zip(&self, track_id: &str) -> Result<EstadoZip, ErrorDian> {
        Self::validar_track(track_id)?;
        let metodo = Metodo::GetStatusZip;
        let r = self
            .consulta(metodo, cuerpo_solicitud(metodo, &[("trackId", track_id)]))
            .await?;
        let Respuesta::Zip(z) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        if let EstadoZip::Terminado(v) = &z {
            if v.iter().all(|r| {
                matches!(
                    r.codigo,
                    CodigoEstado::TrackIdNoEncontrado | CodigoEstado::NsuNoEncontrado
                )
            }) {
                let codigo = v
                    .first()
                    .map(|r| r.codigo_texto.clone())
                    .unwrap_or_default();
                return Err(ErrorDian::NoEncontrado { codigo });
            }
            for r in v {
                Self::log_dian(metodo, "", r);
            }
        }
        Ok(z)
    }

    /// `GetNumberingRange` (§7.15). `account_code`: NIT del facturador;
    /// `account_code_t`: NIT del dueño del software (el mismo en software
    /// propio); `software_code`: SoftwareID. Según el anexo (pág. 356) solo
    /// existe en producción; en habilitación el catálogo entrega el rango.
    ///
    /// # Errors
    /// [`ErrorDian::Documento`] si un NIT no son solo dígitos; errores de
    /// transporte.
    pub async fn get_numbering_range(
        &self,
        account_code: &str,
        account_code_t: &str,
        software_code: &SecretString,
    ) -> Result<RespuestaNumeracion, ErrorDian> {
        let digitos =
            |s: &str| !s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_digit());
        if !digitos(account_code) || !digitos(account_code_t) {
            return Err(ErrorDian::Documento("NIT sin DV, solo dígitos"));
        }
        let metodo = Metodo::GetNumberingRange;
        let cuerpo = cuerpo_solicitud(
            metodo,
            &[
                ("accountCode", account_code),
                ("accountCodeT", account_code_t),
                ("softwareCode", software_code.expose_secret()),
            ],
        );
        let r = self.consulta(metodo, cuerpo).await?;
        let Respuesta::Numeracion(n) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        info!(
            metodo = metodo.nombre(),
            nit_emisor = account_code,
            estado = n.codigo_operacion.as_str(),
            codigo = n.rangos.len(),
            "respuesta DIAN"
        );
        Ok(n)
    }

    /// `GetXmlByDocumentKey` (§7.14).
    ///
    /// # Errors
    /// Errores de transporte o de respuesta.
    pub async fn get_xml_by_document_key(&self, track_id: &str) -> Result<RespuestaXml, ErrorDian> {
        Self::validar_track(track_id)?;
        let metodo = Metodo::GetXmlByDocumentKey;
        let r = self
            .consulta(metodo, cuerpo_solicitud(metodo, &[("trackId", track_id)]))
            .await?;
        let Respuesta::Xml(x) = r else {
            return Err(ErrorDian::Respuesta("respuesta de otro método"));
        };
        info!(
            metodo = metodo.nombre(),
            cufe = track_id,
            estado = x.codigo.as_str(),
            "respuesta DIAN"
        );
        Ok(x)
    }
}

async fn leer_limitado(mut resp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, Fallo> {
    let mut v = Zeroizing::new(Vec::new());
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                if v.len().saturating_add(c.len()) > MAX_RESPUESTA {
                    return Err(Fallo::Definitivo(ErrorDian::Limite(
                        "respuesta demasiado grande",
                    )));
                }
                v.extend_from_slice(&c);
            }
            Ok(None) => return Ok(v),
            Err(e) => return Err(Fallo::Transporte(clasificar(&e))),
        }
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn destinos_y_ambientes() {
        assert_eq!(Destino::habilitacion().ambiente(), Ambiente::Pruebas);
        assert!(Destino::habilitacion().es_habilitacion_dian());
        assert_eq!(Destino::produccion().ambiente(), Ambiente::Produccion);
        assert!(Destino::nuevo(URL_PRODUCCION, Ambiente::Produccion).is_ok());
        // Producción con ambiente 2 o habilitación con ambiente 1: no.
        assert!(Destino::nuevo(URL_PRODUCCION, Ambiente::Pruebas).is_err());
        assert!(Destino::nuevo(URL_HABILITACION, Ambiente::Produccion).is_err());
        // El simulador local solo en pruebas.
        assert!(Destino::nuevo("https://127.0.0.1:8443/x.svc", Ambiente::Pruebas).is_ok());
        assert!(Destino::nuevo("https://127.0.0.1:8443/x.svc", Ambiente::Produccion).is_err());
        // Sin TLS o a otro host: no.
        assert!(Destino::nuevo("http://vpfe-hab.dian.gov.co/x.svc", Ambiente::Pruebas).is_err());
        assert!(Destino::nuevo("https://ejemplo.com/x.svc", Ambiente::Pruebas).is_err());
        assert!(Destino::nuevo("https://dian.gov.co.ejemplo.com/x", Ambiente::Pruebas).is_err());
        // Userinfo y puertos distintos de 443 en hosts de la DIAN: no.
        let hab = "vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc";
        assert!(Destino::nuevo(&format!("https://u:p@{hab}"), Ambiente::Pruebas).is_err());
        assert!(Destino::nuevo(&format!("https://u@{hab}"), Ambiente::Pruebas).is_err());
        assert!(
            Destino::nuevo("https://vpfe-hab.dian.gov.co:8443/x.svc", Ambiente::Pruebas).is_err()
        );
        assert!(
            Destino::nuevo("https://vpfe.dian.gov.co:444/x.svc", Ambiente::Produccion).is_err()
        );
        assert!(
            Destino::nuevo("https://vpfe-hab.dian.gov.co:443/x.svc", Ambiente::Pruebas).is_ok()
        );
        assert!(Destino::nuevo("https://u:p@127.0.0.1:9/x", Ambiente::Pruebas).is_err());
    }

    #[test]
    fn nombres_de_zip() {
        assert!(nombre_zip_valido("z09003730760002600000001.zip"));
        assert!(!nombre_zip_valido("../z.zip"));
        assert!(!nombre_zip_valido("z.xml"));
        assert!(!nombre_zip_valido(&format!("{}.zip", "z".repeat(100))));
    }

    #[test]
    fn deteccion_de_fault() {
        assert!(es_fault(b"<s:Envelope><s:Body><s:Fault>"));
        assert!(!es_fault(b"<s:Envelope><s:Body><X/>"));
    }
}
