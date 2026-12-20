//! Manejo de cada evento del outbox.
//!
//! Regla de oro: **ninguna transacción abierta mientras se habla con la
//! DIAN, el almacén o el SMTP** (`idle_in_transaction_session_timeout` es de
//! 30 s). Cada paso es: leer → llamar afuera → `abrir_trabajo` (verifica el
//! lease: fencing) → registrar todo de forma atómica. Mientras el evento se
//! procesa, el lease se renueva cada tercio ([`Store::renovar_lease`]): una
//! llamada larga a la DIAN no lo pierde, y si el proceso muere el lease
//! vence y otro worker lo retoma.
//!
//! # `enviar_dian`
//!
//! 1. `firmado`: se asignan los nombres (`fv|nc|nd…xml`, `z…zip`), se
//!    confirma `firmado → enviado` (con el lease todavía vivo) y **después**
//!    se llama a `SendBillSync`. Si el proceso muere tras la llamada, el
//!    documento queda `enviado`: quien retome el evento no reenvía, consulta
//!    con `GetStatus`.
//! 2. Resultado: aceptado → AR al almacén, `aceptado` y se encola
//!    `entregar_adquirente`; rechazado → AR, `rechazado` y las reglas en la
//!    auditoría; cualquier otra cosa (timeout, 5xx, "en proceso", circuito
//!    abierto, SOAP Fault) → `incierto` y `consultar_estado` (lógica de la
//!    fase 4: nunca reenvío a ciegas).
//!
//! # `consultar_estado`
//!
//! `GetStatus` por CUFE: final → se registra; en proceso o error de red →
//! se reprograma; "no encontrado" `FE_WORKER_REENVIAR_TRAS` veces seguidas
//! → `incierto → enviado` y se reenvía (la DIAN nunca lo recibió; si sí lo
//! tenía, la regla 90 de duplicado lleva otra vez a `GetStatus`).
//!
//! # `entregar_adquirente`
//!
//! PDF y `AttachedDocument` deterministas (mismo XML y AR → mismos bytes;
//! la firma del AD usa el instante de validación de la DIAN), subidos y
//! registrados una sola vez; luego el correo con el ZIP. La tabla
//! `entregas` evita reenviar: `enviando` se confirma antes de hablar con
//! el SMTP y `enviado` apenas lo acepta.
//!
//! **Ventana residual (al menos una vez):** si el proceso muere entre la
//! aceptación del SMTP y el `UPDATE … enviado` (milisegundos), el
//! reintento reenvía el correo con el **mismo `Message-ID`**, que los
//! clientes de correo usan para descartar duplicados. No hay forma de
//! preguntarle a un servidor SMTP si ya recibió un mensaje.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use fe_crypto::Signer;
use fe_dian::nombres::{NombreArchivo, TipoArchivo};
use fe_dian::{ClienteDian, DocumentoFirmado, ErrorDian, RespuestaDian};
use fe_store::almacen::AlmacenObjetos;
use fe_store::auditoria::EventoAuditoria;
use fe_store::entrega::EstadoEntrega;
use fe_store::outbox::{Reprogramado, TrabajoOutbox};
use fe_store::pii::ClavePii;
use fe_store::{
    ClaseDocumento, DocumentoGuardado, ErrorStore, EstadoDocumento, EventoOutbox, NuevoArtefacto,
    Store, TipoArtefacto,
};

use crate::correo::{self, Correo, ErrorCorreo, Mensajero};
use crate::metricas::Metricas;

/// Dependencias para procesar eventos (sin ellas el worker solo hace
/// mantenimiento).
#[derive(Clone)]
pub struct Procesamiento {
    /// Cliente de la DIAN.
    pub dian: Arc<ClienteDian>,
    /// Firmador del `AttachedDocument` (el mismo del sobre SOAP).
    pub firmador: Arc<dyn Signer>,
    /// Correo.
    pub mensajero: Arc<dyn Mensajero>,
}

impl std::fmt::Debug for Procesamiento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Procesamiento")
            .field("dian", &self.dian)
            .finish_non_exhaustive()
    }
}

/// Parámetros del procesamiento.
#[derive(Debug, Clone)]
pub struct Reglas {
    /// Código del proveedor tecnológico en los nombres (`ppp`, §6.5.7).
    pub ppp: String,
    /// Dominio del `Message-ID` (`<documento@dominio>`).
    pub dominio_correo: String,
    /// Línea de negocio opcional del asunto (§9.1).
    pub linea_negocio: Option<String>,
    /// Opciones del PDF (leyenda del software).
    pub pdf: fe_pdf::Opciones,
    /// Espera antes de la primera consulta de un envío incierto.
    pub espera_consulta: Duration,
    /// Tope de la espera entre consultas.
    pub espera_consulta_max: Duration,
    /// Consultas "no encontrado" antes de reenviar.
    pub reenviar_tras: i32,
    /// Base del backoff del correo.
    pub espera_correo: Duration,
    /// Tope del backoff del correo.
    pub espera_correo_max: Duration,
    /// Espera ante errores de infraestructura (almacén, base).
    pub espera_error: Duration,
}

impl Default for Reglas {
    fn default() -> Self {
        Self {
            ppp: "000".into(),
            dominio_correo: "facturacion.invalid".into(),
            linea_negocio: None,
            pdf: fe_pdf::Opciones::default(),
            espera_consulta: Duration::from_secs(30),
            espera_consulta_max: Duration::from_secs(15 * 60),
            reenviar_tras: 5,
            espera_correo: Duration::from_secs(30),
            espera_correo_max: Duration::from_secs(60 * 60),
            espera_error: Duration::from_secs(30),
        }
    }
}

/// Puntos de falla para las pruebas de reinicio (feature `pruebas`): el
/// handler "muere" ahí (no registra nada y deja el lease vencer).
#[cfg(feature = "pruebas")]
#[derive(Debug, Default)]
pub struct Fallas {
    /// Después de la respuesta de la DIAN, antes de registrarla.
    pub tras_dian: std::sync::atomic::AtomicBool,
    /// Después de subir PDF/AD, antes de hablar con el SMTP.
    pub antes_smtp: std::sync::atomic::AtomicBool,
    /// Después de que el SMTP acepta, antes de marcar `enviado`.
    pub tras_smtp: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "pruebas")]
impl Fallas {
    fn tomar(b: &std::sync::atomic::AtomicBool) -> bool {
        b.swap(false, std::sync::atomic::Ordering::SeqCst)
    }
}

/// Contexto compartido por las tareas.
pub struct Contexto {
    /// Base (rol `fe_worker`).
    pub store: Store,
    /// Almacén de objetos.
    pub almacen: Arc<dyn AlmacenObjetos>,
    /// Cifrado de PII (correo del adquirente).
    pub pii: Arc<ClavePii>,
    /// Métricas.
    pub metricas: Arc<Metricas>,
    /// DIAN, firma y correo.
    pub procesamiento: Procesamiento,
    /// Parámetros.
    pub reglas: Reglas,
    /// Identificador del worker (dueño de los leases).
    pub id_worker: String,
    /// Lease de cada evento; se renueva cada tercio mientras el evento se
    /// procesa (llamadas largas a la DIAN). `None`: sin renovación.
    pub lease: Option<Duration>,
    /// Fallas simuladas.
    #[cfg(feature = "pruebas")]
    pub fallas: Arc<Fallas>,
}

/// Resultado de un evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resultado {
    /// Completado (y encolados los siguientes).
    Completado,
    /// Reprogramado.
    Reintento,
    /// Agotó los intentos.
    Fallido,
    /// Otro worker tomó el evento: se descartó el resultado.
    LeasePerdido,
    /// Falla simulada (pruebas): nada registrado.
    Caido,
}

impl Resultado {
    /// Etiqueta de métrica.
    #[must_use]
    pub const fn etiqueta(self) -> &'static str {
        match self {
            Self::Completado => "completado",
            Self::Reintento => "reintento",
            Self::Fallido => "fallido",
            Self::LeasePerdido => "lease_perdido",
            Self::Caido => "caido",
        }
    }
}

/// Error interno de un handler (se reprograma con su código).
#[derive(Debug)]
enum Fallo {
    Store(ErrorStore),
    Almacen(String),
    Dato(&'static str),
    Tarea,
    #[cfg_attr(not(feature = "pruebas"), allow(dead_code))]
    Caido,
}

impl From<ErrorStore> for Fallo {
    fn from(e: ErrorStore) -> Self {
        Self::Store(e)
    }
}

impl Fallo {
    fn codigo(&self) -> String {
        match self {
            Self::Store(ErrorStore::LeasePerdido) => "lease-perdido".into(),
            Self::Store(ErrorStore::Pii(_)) => "pii".into(),
            Self::Store(_) => "base".into(),
            Self::Almacen(c) => format!("almacen-{c}"),
            Self::Dato(d) => format!("dato-{}", d.replace(' ', "-")),
            Self::Tarea => "tarea".into(),
            Self::Caido => "caido".into(),
        }
    }
}

type R<T> = Result<T, Fallo>;

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, d).as_ref());
    out
}

/// `renovar` nunca termina; el brazo del `select!` es inalcanzable.
fn unreachable_pending() -> R<Resultado> {
    Err(Fallo::Tarea)
}

fn espera_exponencial(base: Duration, max: Duration, intento: i32) -> Duration {
    let n = u32::try_from(intento.saturating_sub(1).clamp(0, 16)).unwrap_or(0);
    base.saturating_mul(1u32 << n).min(max)
}

impl Contexto {
    /// Renueva el lease cada tercio hasta perderlo (nunca termina bien).
    async fn renovar(&self, t: &TrabajoOutbox, lease: Duration) {
        let mut intervalo = tokio::time::interval(lease / 3);
        intervalo.tick().await;
        loop {
            intervalo.tick().await;
            match self.store.renovar_lease(t.id, &self.id_worker, lease).await {
                Ok(()) => {}
                Err(ErrorStore::LeasePerdido) => {
                    tracing::warn!(
                        evento = t.evento.as_str(),
                        "lease perdido durante el procesamiento"
                    );
                    std::future::pending::<()>().await;
                }
                Err(e) => tracing::warn!(error = %e, "no se pudo renovar el lease"),
            }
        }
    }

    /// Procesa un evento reclamado.
    pub async fn procesar(&self, t: &TrabajoOutbox) -> Resultado {
        let trabajo = async {
            match t.evento {
                EventoOutbox::EnviarDian => self.enviar_dian(t).await,
                EventoOutbox::ConsultarEstado => self.consultar_estado(t).await,
                EventoOutbox::EntregarAdquirente => self.entregar(t).await,
            }
        };
        let r = match self.lease {
            Some(lease) => {
                tokio::select! {
                    r = trabajo => r,
                    () = self.renovar(t, lease) => unreachable_pending(),
                }
            }
            None => trabajo.await,
        };
        let r = match r {
            Ok(r) => r,
            Err(Fallo::Store(ErrorStore::LeasePerdido)) => Resultado::LeasePerdido,
            Err(Fallo::Caido) => Resultado::Caido,
            Err(f) => {
                tracing::warn!(evento = t.evento.as_str(), error = %f.codigo(), "evento con error; se reprograma");
                self.reprogramar(t, self.reglas.espera_error, &f.codigo())
                    .await
            }
        };
        self.metricas.evento(t.evento.as_str(), r.etiqueta());
        r
    }

    async fn reprogramar(&self, t: &TrabajoOutbox, espera: Duration, codigo: &str) -> Resultado {
        match self
            .store
            .reprogramar_outbox(t.id, &self.id_worker, espera, codigo)
            .await
        {
            Ok(Reprogramado::Reintentar) => Resultado::Reintento,
            Ok(Reprogramado::Fallido) => {
                tracing::error!(
                    evento = t.evento.as_str(),
                    codigo,
                    "evento agotó los intentos"
                );
                Resultado::Fallido
            }
            Err(ErrorStore::LeasePerdido) => Resultado::LeasePerdido,
            Err(e) => {
                // El lease vencerá y otro worker lo retomará.
                tracing::error!(error = %e, "no se pudo reprogramar el evento");
                Resultado::Reintento
            }
        }
    }

    async fn documento(&self, t: &TrabajoOutbox) -> R<DocumentoGuardado> {
        self.store
            .documento(t.emisor_id, t.documento_id)
            .await?
            .ok_or(Fallo::Dato("documento inexistente"))
    }

    async fn nit(&self, t: &TrabajoOutbox) -> R<String> {
        self.store
            .nit_emisor(t.emisor_id)
            .await?
            .ok_or(Fallo::Dato("emisor inexistente"))
    }

    /// Lee un artefacto y verifica su SHA-256.
    async fn leer(&self, doc: &DocumentoGuardado, tipo: TipoArtefacto) -> R<Option<Vec<u8>>> {
        let Some(a) = self.store.artefacto(doc.id, tipo).await? else {
            return Ok(None);
        };
        let datos = self
            .almacen
            .leer(&a.llave_objeto)
            .await
            .map_err(|_| Fallo::Almacen("lectura".into()))?;
        if sha256(&datos).as_slice() != a.sha256.as_slice() {
            tracing::error!(cufe = %doc.cufe, tipo = tipo.as_str(), "artefacto alterado: SHA-256 distinto");
            return Err(Fallo::Dato("artefacto alterado"));
        }
        Ok(Some(datos))
    }

    /// Llave de un artefacto nuevo: misma carpeta que el XML firmado.
    async fn llave(&self, doc: &DocumentoGuardado, archivo: &str) -> R<String> {
        let a = self
            .store
            .artefacto(doc.id, TipoArtefacto::XmlFirmado)
            .await?
            .ok_or(Fallo::Dato("sin XML firmado"))?;
        let (carpeta, _) = a
            .llave_objeto
            .rsplit_once('/')
            .ok_or(Fallo::Dato("llave del XML"))?;
        Ok(format!("{carpeta}/{archivo}"))
    }

    /// Sube un objeto (idempotente) y devuelve su registro.
    async fn subir(
        &self,
        doc: &DocumentoGuardado,
        tipo: TipoArtefacto,
        archivo: &str,
        datos: Vec<u8>,
        contenido: &str,
    ) -> R<NuevoArtefacto> {
        let llave = self.llave(doc, archivo).await?;
        let a = NuevoArtefacto {
            documento_id: doc.id,
            tipo,
            llave_objeto: llave.clone(),
            sha256: sha256(&datos),
            tamano: i64::try_from(datos.len()).unwrap_or(i64::MAX),
            tipo_contenido: contenido.into(),
        };
        self.almacen
            .guardar(&llave, datos, contenido)
            .await
            .map_err(|e| {
                tracing::error!(cufe = %doc.cufe, error = %e, "no se pudo guardar un artefacto");
                Fallo::Almacen("escritura".into())
            })?;
        Ok(a)
    }

    async fn nombre(
        &self,
        doc: &DocumentoGuardado,
        nit: &str,
        tipo: TipoArchivo,
    ) -> R<NombreArchivo> {
        let anio = doc.emitido_en.to_offset(fe_domain::OFFSET_COLOMBIA).year();
        let ppp = self.reglas.ppp.clone();
        let nit_s = nit.to_owned();
        let a = self
            .store
            .nombre_archivo(doc.emisor_id, doc.id, tipo.prefijo(), anio, move |c| {
                NombreArchivo::nuevo(tipo, &nit_s, &ppp, anio, c)
                    .ok()
                    .map(|n| n.archivo())
            })
            .await?;
        NombreArchivo::nuevo(tipo, nit, &self.reglas.ppp, anio, a.consecutivo)
            .map_err(|_| Fallo::Dato("nombre de archivo"))
    }

    // ------------------------------------------------------------------
    // enviar_dian
    // ------------------------------------------------------------------

    async fn enviar_dian(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let doc = self.documento(t).await?;
        match doc.estado {
            EstadoDocumento::Firmado => {}
            // Retomado tras una caída después de confirmar `enviado`: la
            // llamada pudo salir. Nunca se reenvía a ciegas.
            EstadoDocumento::Enviado => {
                tracing::warn!(cufe = %doc.cufe, estado = "enviado", "envío retomado; se consulta GetStatus antes de reenviar");
                return self.consultar_y_registrar(t, &doc).await;
            }
            EstadoDocumento::Incierto => {
                let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.completar(&[(EventoOutbox::ConsultarEstado, Duration::ZERO)])
                    .await?;
                return Ok(Resultado::Completado);
            }
            EstadoDocumento::Aceptado | EstadoDocumento::Rechazado | EstadoDocumento::Borrador => {
                let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.completar(&[]).await?;
                return Ok(Resultado::Completado);
            }
        }
        let dian = &self.procesamiento.dian;
        if dian.estado_circuito() == fe_dian::EstadoCircuito::Abierto {
            return Ok(self
                .reprogramar(t, self.reglas.espera_error, "circuito-abierto")
                .await);
        }
        let nit = self.nit(t).await?;
        let xml = self
            .leer(&doc, TipoArtefacto::XmlFirmado)
            .await?
            .ok_or(Fallo::Dato("sin XML firmado"))?;
        let tipo = match doc.clase {
            ClaseDocumento::Factura => TipoArchivo::FacturaVenta,
            ClaseDocumento::NotaCredito => TipoArchivo::NotaCredito,
            ClaseDocumento::NotaDebito => TipoArchivo::NotaDebito,
        };
        let n_xml = self.nombre(&doc, &nit, tipo).await?;
        let n_zip = self.nombre(&doc, &nit, TipoArchivo::Zip).await?;
        let firmado = DocumentoFirmado::nuevo(n_xml.archivo(), xml)
            .map_err(|_| Fallo::Dato("XML firmado ilegible"))?;
        if firmado.ambiente() != dian.destino().ambiente() {
            tracing::error!(cufe = %doc.cufe, nit_emisor = %nit, "ambiente del documento distinto del destino DIAN");
            return Ok(self
                .reprogramar(t, self.reglas.espera_consulta_max, "ambiente")
                .await);
        }
        // `firmado -> enviado` confirmado ANTES de llamar (lease vivo).
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.transicionar(EstadoDocumento::Firmado, EstadoDocumento::Enviado, None)
            .await?;
        tx.confirmar().await?;
        let r = self.send_bill_sync(&firmado, &n_zip.archivo()).await;
        self.registrar_envio(t, &doc, &nit, EstadoDocumento::Enviado, r)
            .await
    }

    async fn send_bill_sync(
        &self,
        firmado: &DocumentoFirmado,
        zip: &str,
    ) -> Result<RespuestaDian, ErrorDian> {
        let t0 = Instant::now();
        let r = self.procesamiento.dian.send_bill_sync(firmado, zip).await;
        self.metricas.latencia_dian("SendBillSync", t0.elapsed());
        r
    }

    async fn get_status(&self, cufe: &str) -> Result<RespuestaDian, ErrorDian> {
        let t0 = Instant::now();
        let r = self.procesamiento.dian.get_status(cufe).await;
        self.metricas.latencia_dian("GetStatus", t0.elapsed());
        r
    }

    /// Registra el resultado de un envío hecho desde `de` (`enviado`).
    async fn registrar_envio(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        de: EstadoDocumento,
        r: Result<RespuestaDian, ErrorDian>,
    ) -> R<Resultado> {
        #[cfg(feature = "pruebas")]
        if Fallas::tomar(&self.fallas.tras_dian) {
            return Err(Fallo::Caido);
        }
        match r {
            Ok(resp) => self.aceptado(t, doc, nit, de, &resp).await,
            Err(ErrorDian::Rechazado(resp)) if resp.es_duplicado() => {
                // Regla 90: la DIAN ya lo tenía; el estado real lo da GetStatus.
                self.incierto(t, doc, nit, de, "duplicado", Duration::ZERO)
                    .await
            }
            Err(ErrorDian::Rechazado(resp)) => self.rechazado(t, doc, nit, de, &resp).await,
            Err(e) => {
                let codigo = e.codigo();
                self.incierto(t, doc, nit, de, &codigo, self.reglas.espera_consulta)
                    .await
            }
        }
    }

    async fn aceptado(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        de: EstadoDocumento,
        resp: &RespuestaDian,
    ) -> R<Resultado> {
        let ar = self.guardar_ar(doc, resp).await?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if let Some(a) = &ar {
            tx.registrar_artefacto(a).await?;
        }
        tx.transicionar(de, EstadoDocumento::Aceptado, Some(&resp.codigo_texto))
            .await?;
        tx.completar(&[(EventoOutbox::EntregarAdquirente, Duration::ZERO)])
            .await?;
        self.metricas.respuesta_dian("aceptado");
        tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "aceptado", codigo = %resp.codigo_texto, "documento aceptado por la DIAN");
        Ok(Resultado::Completado)
    }

    async fn rechazado(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        de: EstadoDocumento,
        resp: &RespuestaDian,
    ) -> R<Resultado> {
        let ar = self.guardar_ar(doc, resp).await?;
        let reglas = resp.reglas_rechazo().join(",");
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if let Some(a) = &ar {
            tx.registrar_artefacto(a).await?;
        }
        tx.transicionar(de, EstadoDocumento::Rechazado, Some(&resp.codigo_texto))
            .await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "documento.rechazo", Some(doc.id))
                .con("codigo_dian", resp.codigo_texto.clone())
                .con("reglas", reglas.chars().take(500).collect::<String>()),
        )
        .await?;
        tx.completar(&[]).await?;
        self.metricas.respuesta_dian("rechazado");
        tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "rechazado", codigo = %resp.codigo_texto, reglas = %reglas, "documento rechazado por la DIAN");
        Ok(Resultado::Completado)
    }

    async fn incierto(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        de: EstadoDocumento,
        codigo: &str,
        espera: Duration,
    ) -> R<Resultado> {
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if de != EstadoDocumento::Incierto {
            tx.transicionar(de, EstadoDocumento::Incierto, None).await?;
        }
        tx.completar(&[(EventoOutbox::ConsultarEstado, espera)])
            .await?;
        self.metricas.respuesta_dian("incierto");
        tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "incierto", codigo, "resultado del envío incierto; se reconcilia con GetStatus");
        Ok(Resultado::Completado)
    }

    /// Sube el `ApplicationResponse` si viene y aún no está registrado.
    async fn guardar_ar(
        &self,
        doc: &DocumentoGuardado,
        resp: &RespuestaDian,
    ) -> R<Option<NuevoArtefacto>> {
        let Some(ar) = resp.application_response.clone() else {
            return Ok(None);
        };
        if self
            .store
            .artefacto(doc.id, TipoArtefacto::ApplicationResponse)
            .await?
            .is_some()
        {
            return Ok(None);
        }
        Ok(Some(
            self.subir(
                doc,
                TipoArtefacto::ApplicationResponse,
                "application-response.xml",
                ar,
                "application/xml",
            )
            .await?,
        ))
    }

    // ------------------------------------------------------------------
    // consultar_estado
    // ------------------------------------------------------------------

    async fn consultar_estado(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let doc = self.documento(t).await?;
        match doc.estado {
            EstadoDocumento::Incierto | EstadoDocumento::Enviado => {
                self.consultar_y_registrar(t, &doc).await
            }
            _ => {
                let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.completar(&[]).await?;
                Ok(Resultado::Completado)
            }
        }
    }

    async fn consultar_y_registrar(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
    ) -> R<Resultado> {
        let nit = self.nit(t).await?;
        let espera = espera_exponencial(
            self.reglas.espera_consulta,
            self.reglas.espera_consulta_max,
            t.intento,
        );
        match self.get_status(&doc.cufe).await {
            Ok(resp) => self.aceptado(t, doc, &nit, doc.estado, &resp).await,
            Err(ErrorDian::Rechazado(resp)) => {
                self.rechazado(t, doc, &nit, doc.estado, &resp).await
            }
            Err(ErrorDian::NoEncontrado { .. })
                if doc.estado == EstadoDocumento::Incierto
                    && t.intento >= self.reglas.reenviar_tras =>
            {
                tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "incierto", "la DIAN no conoce el documento tras varias consultas; se reenvía");
                self.reenviar(t, doc, &nit).await
            }
            Err(ErrorDian::NoEncontrado { .. }) if doc.estado == EstadoDocumento::Enviado => {
                // Retomado: a reconciliar desde `incierto`.
                self.incierto(
                    t,
                    doc,
                    &nit,
                    EstadoDocumento::Enviado,
                    "no-encontrado",
                    espera,
                )
                .await
            }
            Err(e) => {
                if doc.estado == EstadoDocumento::Enviado {
                    return self
                        .incierto(t, doc, &nit, EstadoDocumento::Enviado, &e.codigo(), espera)
                        .await;
                }
                tracing::info!(cufe = %doc.cufe, estado = "incierto", codigo = %e.codigo(), "GetStatus sin estado final; se reprograma");
                Ok(self.reprogramar(t, espera, &e.codigo()).await)
            }
        }
    }

    async fn reenviar(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
    ) -> R<Resultado> {
        let xml = self
            .leer(doc, TipoArtefacto::XmlFirmado)
            .await?
            .ok_or(Fallo::Dato("sin XML firmado"))?;
        let tipo = match doc.clase {
            ClaseDocumento::Factura => TipoArchivo::FacturaVenta,
            ClaseDocumento::NotaCredito => TipoArchivo::NotaCredito,
            ClaseDocumento::NotaDebito => TipoArchivo::NotaDebito,
        };
        let n_xml = self.nombre(doc, nit, tipo).await?;
        let n_zip = self.nombre(doc, nit, TipoArchivo::Zip).await?;
        let firmado = DocumentoFirmado::nuevo(n_xml.archivo(), xml)
            .map_err(|_| Fallo::Dato("XML firmado ilegible"))?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.transicionar(EstadoDocumento::Incierto, EstadoDocumento::Enviado, None)
            .await?;
        tx.confirmar().await?;
        let r = self.send_bill_sync(&firmado, &n_zip.archivo()).await;
        self.registrar_envio(t, doc, nit, EstadoDocumento::Enviado, r)
            .await
    }

    // ------------------------------------------------------------------
    // entregar_adquirente
    // ------------------------------------------------------------------

    async fn entregar(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let doc = self.documento(t).await?;
        if doc.estado != EstadoDocumento::Aceptado {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        let message_id = format!("<{}@{}>", doc.id, self.reglas.dominio_correo);
        if let Some(e) = self.store.entrega(doc.id).await?
            && e.estado != EstadoEntrega::Enviando
        {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        let nit = self.nit(t).await?;
        let (xml, ar) = self.xml_y_ar(t, &doc).await?;
        let n_ad = self
            .nombre(&doc, &nit, TipoArchivo::AttachedDocument)
            .await?;
        let (pdf, ad) = self.pdf_y_ad(t, &doc, &xml, &ar).await?;

        let correo = self.store.correo_adquirente(doc.id, &self.pii).await?;
        let Some(destino) = correo else {
            let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.registrar_sin_correo(&message_id).await?;
            tx.auditar(
                &EventoAuditoria::nuevo(t.emisor_id, "documento.entrega", Some(doc.id))
                    .con("resultado", "sin_correo"),
            )
            .await?;
            tx.completar(&[]).await?;
            self.metricas.correo("sin_correo");
            tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "sin_correo", "adquirente sin correo: entrega no aplica");
            return Ok(Resultado::Completado);
        };

        let base = n_ad.base().to_owned();
        let (zip, nombre_zip) = empaquetar(base, ad, pdf).await?;
        let asunto = correo::asunto(&xml, self.reglas.linea_negocio.as_deref())
            .map_err(|_| Fallo::Dato("asunto"))?;
        let entrega = self.store.iniciar_envio_correo(doc.id, &message_id).await?;
        if entrega.estado != EstadoEntrega::Enviando {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        #[cfg(feature = "pruebas")]
        if Fallas::tomar(&self.fallas.antes_smtp) {
            return Err(Fallo::Caido);
        }
        let c = Correo {
            destino,
            asunto,
            cuerpo: cuerpo_correo(&doc),
            message_id: entrega.message_id.clone(),
            nombre_adjunto: nombre_zip,
            adjunto: zip,
        };
        let t0 = Instant::now();
        let r = self.procesamiento.mensajero.enviar(&c).await;
        self.metricas.latencia_smtp(t0.elapsed());
        drop(c);
        match r {
            Ok(()) => {
                #[cfg(feature = "pruebas")]
                if Fallas::tomar(&self.fallas.tras_smtp) {
                    return Err(Fallo::Caido);
                }
                // Primero `enviado` (autocommit), luego el evento.
                self.store.marcar_correo_enviado(doc.id).await?;
                self.metricas.correo("enviado");
                tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entregado", intentos = entrega.intentos, "correo al adquirente enviado");
                let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.auditar(
                    &EventoAuditoria::nuevo(t.emisor_id, "documento.entrega", Some(doc.id))
                        .con("resultado", "enviado")
                        .con("canal", "correo"),
                )
                .await?;
                tx.completar(&[]).await?;
                Ok(Resultado::Completado)
            }
            Err(e) => {
                let codigo = e.codigo();
                self.store.registrar_error_correo(doc.id, &codigo).await?;
                self.metricas.correo("error");
                let espera = match e {
                    ErrorCorreo::Transitorio(_) => espera_exponencial(
                        self.reglas.espera_correo,
                        self.reglas.espera_correo_max,
                        t.intento,
                    ),
                    ErrorCorreo::Permanente(_) | ErrorCorreo::Mensaje(_) => {
                        self.reglas.espera_correo_max
                    }
                };
                tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entrega_fallida", codigo = %codigo, "no se pudo enviar el correo; se reintenta");
                Ok(self.reprogramar(t, espera, &codigo).await)
            }
        }
    }

    /// XML firmado y `ApplicationResponse` (si no se guardó en el envío, se
    /// pide con `GetStatus`).
    async fn xml_y_ar(&self, t: &TrabajoOutbox, doc: &DocumentoGuardado) -> R<(Vec<u8>, Vec<u8>)> {
        let xml = self
            .leer(doc, TipoArtefacto::XmlFirmado)
            .await?
            .ok_or(Fallo::Dato("sin XML firmado"))?;
        if let Some(ar) = self.leer(doc, TipoArtefacto::ApplicationResponse).await? {
            return Ok((xml, ar));
        }
        let resp = self
            .get_status(&doc.cufe)
            .await
            .map_err(|_| Fallo::Dato("sin ApplicationResponse"))?;
        let a = self
            .guardar_ar(doc, &resp)
            .await?
            .ok_or(Fallo::Dato("sin ApplicationResponse"))?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.registrar_artefacto(&a).await?;
        tx.confirmar().await?;
        let ar = resp
            .application_response
            .ok_or(Fallo::Dato("sin ApplicationResponse"))?;
        Ok((xml, ar))
    }

    /// PDF y `AttachedDocument` firmado: los registrados o, si faltan, los
    /// genera (determinista) en `spawn_blocking`, los sube y registra.
    async fn pdf_y_ad(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        xml: &[u8],
        ar: &[u8],
    ) -> R<(Vec<u8>, Vec<u8>)> {
        let pdf = self.leer(doc, TipoArtefacto::Pdf).await?;
        let ad = self.leer(doc, TipoArtefacto::AttachedDocument).await?;
        if let (Some(p), Some(a)) = (&pdf, &ad) {
            return Ok((p.clone(), a.clone()));
        }
        let xml_v = xml.to_vec();
        let ar_v = ar.to_vec();
        let numero = doc.numero.clone();
        let opciones = self.reglas.pdf.clone();
        let firmador = Arc::clone(&self.procesamiento.firmador);
        let (pdf_n, ad_n) = tokio::task::spawn_blocking(move || -> Result<_, &'static str> {
            let pdf = fe_pdf::representacion(&xml_v, Some(&ar_v), &opciones).map_err(|_| "pdf")?;
            let v = fe_ubl::attached::leer_validacion(&ar_v).map_err(|_| "ApplicationResponse")?;
            let ad =
                fe_ubl::attached::generar_attached_document(&xml_v, &ar_v, &numero, v.instante)
                    .map_err(|_| "AttachedDocument")?
                    .firmar(firmador.as_ref())
                    .map_err(|_| "firma del AttachedDocument")?;
            Ok((pdf, ad))
        })
        .await
        .map_err(|_| Fallo::Tarea)?
        .map_err(Fallo::Dato)?;
        let mut nuevos = Vec::new();
        let pdf = match pdf {
            Some(p) => p,
            None => {
                nuevos.push(
                    self.subir(
                        doc,
                        TipoArtefacto::Pdf,
                        "representacion.pdf",
                        pdf_n.clone(),
                        fe_pdf::TIPO_CONTENIDO,
                    )
                    .await?,
                );
                pdf_n
            }
        };
        let ad = match ad {
            Some(a) => a,
            None => {
                nuevos.push(
                    self.subir(
                        doc,
                        TipoArtefacto::AttachedDocument,
                        "attached-document.xml",
                        ad_n.clone(),
                        "application/xml",
                    )
                    .await?,
                );
                ad_n
            }
        };
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        for a in &nuevos {
            tx.registrar_artefacto(a).await?;
        }
        tx.confirmar().await?;
        Ok((pdf, ad))
    }
}

/// ZIP del correo: `ad….xml` y, si cabe en 2 MB, `ad….pdf` (§9.1: el PDF
/// es opcional). En `spawn_blocking`.
async fn empaquetar(base: String, ad: Vec<u8>, pdf: Vec<u8>) -> R<(Vec<u8>, String)> {
    tokio::task::spawn_blocking(move || {
        let n_xml = format!("{base}.xml");
        let n_pdf = format!("{base}.pdf");
        let completo = fe_dian::zip::empaquetar(&[(&n_xml, &ad), (&n_pdf, &pdf)])
            .map_err(|_| Fallo::Dato("zip"))?;
        let zip = if completo.len() <= correo::MAX_ADJUNTO {
            completo
        } else {
            fe_dian::zip::empaquetar(&[(&n_xml, &ad)]).map_err(|_| Fallo::Dato("zip"))?
        };
        if zip.len() > correo::MAX_ADJUNTO {
            return Err(Fallo::Dato("adjunto mayor que 2 MB"));
        }
        Ok((zip, format!("{base}.zip")))
    })
    .await
    .map_err(|_| Fallo::Tarea)?
}

fn cuerpo_correo(doc: &DocumentoGuardado) -> String {
    let tipo = match doc.clase {
        ClaseDocumento::Factura => "la factura electrónica de venta",
        ClaseDocumento::NotaCredito => "la nota crédito electrónica",
        ClaseDocumento::NotaDebito => "la nota débito electrónica",
    };
    format!(
        "Adjuntamos {tipo} {} validada por la DIAN.\r\n\r\nEl archivo ZIP contiene el AttachedDocument (documento electrónico y respuesta de validación de la DIAN) y su representación gráfica.\r\nCUFE/CUDE: {}\r\n",
        doc.numero, doc.cufe
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff() {
        let b = Duration::from_secs(30);
        let m = Duration::from_secs(600);
        assert_eq!(espera_exponencial(b, m, 1), b);
        assert_eq!(espera_exponencial(b, m, 2), Duration::from_secs(60));
        assert_eq!(espera_exponencial(b, m, 20), m);
        assert_eq!(espera_exponencial(b, m, 0), b);
    }
}
