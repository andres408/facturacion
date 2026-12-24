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
//! se reprograma; "no encontrado" `reenviar_tras` veces **seguidas** (racha
//! guardada en `outbox.no_encontrado_seguidos`, no `intentos`: un error de
//! red no suma y "en proceso" la reinicia) → `incierto → enviado` y se
//! reenvía una vez (la DIAN nunca lo recibió; si sí lo tenía, la regla 90
//! de duplicado lleva otra vez a `GetStatus`).
//!
//! # `entregar_adquirente`
//!
//! PDF y `AttachedDocument` deterministas (mismo XML y AR → mismos bytes;
//! la firma del AD usa el instante de validación de la DIAN), subidos y
//! registrados una sola vez. Si el objeto ya existe en el almacén con otro
//! contenido (un intento anterior que no llegó a registrarlo), se usa el
//! guardado: nunca se sobrescribe ni se falla por eso (igual con el AR: se
//! conserva el primero). Luego el correo con el ZIP. La tabla `entregas`
//! evita reenviar: `enviando` se confirma **con fencing** (en la
//! transacción del evento, solo si el lease sigue siendo de este worker)
//! justo antes de hablar con el SMTP, y `enviado` apenas lo acepta.
//!
//! Tope de §9.1 (2 MB por envío): se mide el **mensaje MIME completo**
//! (base64 incluido). Si no cabe, el ZIP va sin el PDF (opcional); si aun
//! así no cabe, el evento queda fallido sin reintentos. Un destinatario
//! inválido tampoco se reintenta. Ambos casos quedan en la auditoría y en
//! `GET /v1/documentos/{id}` como entrega `fallida` (el operador lo
//! reencola con `fe-worker reencolar <id>` tras corregir la causa).
//!
//! # `entregar_contingencia` (Fase 6B)
//!
//! Factura tipo 03 emitida en contingencia: se entrega al adquirente la
//! representación gráfica de la factura de talonario
//! ([`fe_pdf::representacion_talonario`], artefacto `pdf_contingencia`) en
//! un ZIP, **sin** XML ni `AttachedDocument` (Res. 000227 art.
//! 1.5.1.5.9.1; el XML sin validar solo se entrega en fallas de la DIAN).
//! Tabla propia (`entregas_contingencia`) con el mismo protocolo
//! `enviando`/`enviado` y `Message-ID` propio (`<id.contingencia@…>`).
//! Cuando la DIAN acepta la transcripción, la entrega normal
//! (`entregar_adquirente`) manda el `AttachedDocument`. Si el documento ya
//! se validó cuando el evento corre, no se envía el talonario.
//!
//! # Lease perdido
//!
//! Si la renovación falla (otro worker tomó el evento, o no se pudo
//! renovar durante todo un lease), el handler **se cancela** en ese punto
//! (se suelta su futuro): no sigue hablando con la DIAN ni con el SMTP como
//! "zombi". Las escrituras ya hechas son idempotentes o están protegidas
//! por el fencing de `abrir_trabajo`.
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
use fe_store::almacen::{AlmacenObjetos, ErrorAlmacen};
use fe_store::auditoria::EventoAuditoria;
use fe_store::entrega::{CanalEntrega, EstadoEntrega};
use fe_store::outbox::{Reprogramado, TrabajoOutbox};
use fe_store::pii::ClavePii;
use fe_store::{
    ClaseDocumento, DocumentoGuardado, ErrorStore, EstadoDocumento, EventoOutbox, NuevoArtefacto,
    Store, TipoArtefacto,
};

use secrecy::ExposeSecret as _;

use crate::correo::{self, Correo, ErrorCorreo, Mensajero};
use crate::metricas::Metricas;

pub mod radian;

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
    /// Pausa (ms, una vez) con el PDF y el AD listos, antes de confirmar
    /// `enviando`: simula una generación lenta durante la cual se pierde
    /// el lease.
    pub pausa_antes_correo_ms: std::sync::atomic::AtomicU64,
    /// `true` mientras el handler está en esa pausa.
    pub en_pausa: std::sync::atomic::AtomicBool,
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
    /// Eventos RADIAN: secretos, plazos y reloj.
    pub radian: radian::ConfigRadian,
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

fn espera_exponencial(base: Duration, max: Duration, intento: i32) -> Duration {
    let n = u32::try_from(intento.saturating_sub(1).clamp(0, 16)).unwrap_or(0);
    base.saturating_mul(1u32 << n).min(max)
}

impl Contexto {
    /// Renueva el lease cada tercio. Termina **solo** cuando el lease se
    /// perdió (otro dueño, o sin renovar durante un lease completo por
    /// errores de la base): el llamador cancela el handler.
    async fn renovar(&self, t: &TrabajoOutbox, lease: Duration) {
        let mut intervalo = tokio::time::interval(lease / 3);
        intervalo.tick().await;
        let mut ultima_ok = Instant::now();
        loop {
            intervalo.tick().await;
            match self.store.renovar_lease(t.id, &self.id_worker, lease).await {
                Ok(()) => ultima_ok = Instant::now(),
                Err(ErrorStore::LeasePerdido) => {
                    tracing::warn!(
                        evento = t.evento.as_str(),
                        "lease perdido durante el procesamiento; se cancela el evento"
                    );
                    return;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "no se pudo renovar el lease");
                    if ultima_ok.elapsed() >= lease {
                        tracing::warn!(
                            evento = t.evento.as_str(),
                            "lease vencido sin renovar; se cancela el evento"
                        );
                        return;
                    }
                }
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
                EventoOutbox::EnviarEvento => self.enviar_evento(t).await,
                EventoOutbox::ValidarRecibido => self.validar_recibido(t).await,
                EventoOutbox::AceptacionTacita => self.aceptacion_tacita(t).await,
                EventoOutbox::EntregarContingencia => self.entregar_contingencia(t).await,
            }
        };
        let r = match self.lease {
            Some(lease) => {
                // Si `renovar` termina, el lease se perdió: el handler se
                // cancela aquí (se suelta su futuro), no sigue como zombi.
                tokio::select! {
                    r = trabajo => r,
                    () = self.renovar(t, lease) => Err(Fallo::Store(ErrorStore::LeasePerdido)),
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
            .documento(t.emisor_id, t.documento()?)
            .await?
            .ok_or(Fallo::Dato("documento inexistente"))
    }

    async fn nit(&self, t: &TrabajoOutbox) -> R<String> {
        self.store
            .nit_emisor(t.emisor_id)
            .await?
            .ok_or(Fallo::Dato("emisor inexistente"))
    }

    /// Lee un artefacto y verifica su SHA-256: de la base mientras sus
    /// bytes sigan ahí (XML firmado aún sin subir, ver
    /// [`crate::subidas`]), si no del almacén.
    async fn leer(&self, doc: &DocumentoGuardado, tipo: TipoArtefacto) -> R<Option<Vec<u8>>> {
        let Some(a) = self.store.artefacto(doc.id, tipo).await? else {
            return Ok(None);
        };
        if a.en_base
            && let Some(datos) = self.store.contenido_artefacto(doc.id, tipo).await?
        {
            if sha256(&datos).as_slice() != a.sha256.as_slice() {
                tracing::error!(cufe = %doc.cufe, tipo = tipo.as_str(), "artefacto alterado en la base: SHA-256 distinto");
                return Err(Fallo::Dato("artefacto alterado"));
            }
            return Ok(Some(datos));
        }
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

    /// Sube un objeto y devuelve su registro y los bytes **que quedaron**
    /// en el almacén. El almacén no sobrescribe: si la llave ya existe con
    /// otro contenido (un intento anterior subió y no alcanzó a registrar;
    /// p. ej. otro `ApplicationResponse` de `GetStatus`), se usa el
    /// guardado, el primero.
    async fn subir(
        &self,
        doc: &DocumentoGuardado,
        tipo: TipoArtefacto,
        archivo: &str,
        datos: Vec<u8>,
        contenido: &str,
    ) -> R<(NuevoArtefacto, Vec<u8>)> {
        let llave = self.llave(doc, archivo).await?;
        let datos = match self.almacen.guardar(&llave, datos.clone(), contenido).await {
            Ok(()) => datos,
            Err(ErrorAlmacen::YaExiste) => {
                tracing::warn!(cufe = %doc.cufe, tipo = tipo.as_str(), "el artefacto ya existía con otro contenido; se conserva el guardado");
                self.almacen
                    .leer(&llave)
                    .await
                    .map_err(|_| Fallo::Almacen("lectura".into()))?
            }
            Err(e) => {
                tracing::error!(cufe = %doc.cufe, error = %e, "no se pudo guardar un artefacto");
                return Err(Fallo::Almacen("escritura".into()));
            }
        };
        let a = NuevoArtefacto {
            documento_id: doc.id,
            tipo,
            llave_objeto: llave,
            sha256: sha256(&datos),
            tamano: i64::try_from(datos.len()).unwrap_or(i64::MAX),
            tipo_contenido: contenido.into(),
        };
        Ok((a, datos))
    }

    /// Nombre de archivo de la DIAN (§6.5.7-6.5.8, pág. 303-305).
    ///
    /// **Año**: el anexo pide los dos últimos dígitos del "año en vigencia"
    /// (el de generación del archivo) y que el consecutivo se reinicie cada
    /// año. Aquí se usa el año de **emisión** del documento: el nombre se
    /// asigna una vez por documento y tipo (`archivos_documento`) y se
    /// reutiliza en cada reintento, así que un documento emitido el 31 de
    /// diciembre y enviado (o reintentado) el 1 de enero conserva su nombre
    /// en lugar de recibir otro. Como el consecutivo es por (emisor, tipo,
    /// año) en la misma clave, no hay repeticiones; la DIAN no valida el año
    /// del nombre contra la fecha de recepción (no es una regla de rechazo
    /// del anexo). Lo que no puede pasar es repetir un nombre, y eso lo
    /// impide el `UNIQUE` de la tabla.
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
        if let Some((a, _)) = &ar {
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
        if let Some((a, _)) = &ar {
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

    /// Sube el `ApplicationResponse` si viene y aún no está registrado (si
    /// ya hay uno, se conserva el primero).
    async fn guardar_ar(
        &self,
        doc: &DocumentoGuardado,
        resp: &RespuestaDian,
    ) -> R<Option<(NuevoArtefacto, Vec<u8>)>> {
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
            Err(ErrorDian::NoEncontrado { .. }) if doc.estado == EstadoDocumento::Incierto => {
                // Solo cuentan los "no encontrado" SEGUIDOS (racha en la
                // base): un error de red no suma y "en proceso" reinicia.
                let n = self
                    .store
                    .sumar_no_encontrado(t.id, &self.id_worker)
                    .await?;
                if n >= self.reglas.reenviar_tras {
                    tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "incierto", no_encontrado = n, "la DIAN no conoce el documento tras varias consultas seguidas; se reenvía");
                    return self.reenviar(t, doc, &nit).await;
                }
                tracing::info!(cufe = %doc.cufe, estado = "incierto", no_encontrado = n, "GetStatus: la DIAN aún no conoce el documento; se reprograma");
                Ok(self.reprogramar(t, espera, "no-encontrado").await)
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
                if matches!(e, ErrorDian::Procesando) {
                    // La DIAN sí tiene el documento: la racha se reinicia.
                    self.store
                        .reiniciar_no_encontrado(t.id, &self.id_worker)
                        .await?;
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
        let base = n_ad.base().to_owned();
        let (pdf, ad) = self.pdf_y_ad(t, &doc, &xml, &ar, &base).await?;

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
        if !fe_domain::correo_valido(destino.expose_secret()) {
            return self
                .fallar_entrega(t, &doc, &nit, "correo-invalido-destinatario")
                .await;
        }
        let asunto = correo::asunto(&xml, self.reglas.linea_negocio.as_deref())
            .map_err(|_| Fallo::Dato("asunto"))?;
        let plantilla = Correo {
            destino,
            asunto,
            cuerpo: cuerpo_correo(&doc),
            message_id: message_id.clone(),
            nombre_adjunto: format!("{base}.zip"),
            adjunto: Vec::new(),
        };
        let mensajero = Arc::clone(&self.procesamiento.mensajero);
        let armado = tokio::task::spawn_blocking(move || {
            armar_correo(&base, &ad, &pdf, plantilla, &|c| mensajero.medir(c))
        })
        .await
        .map_err(|_| Fallo::Tarea)?;
        let (mut c, con_pdf) = match armado {
            Ok(x) => x,
            Err(e) => {
                return self.fallar_entrega(t, &doc, &nit, &e.codigo()).await;
            }
        };
        if !con_pdf {
            tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, "correo mayor que 2 MB con el PDF: se envía solo el AttachedDocument (el PDF es opcional, §9.1)");
        }
        #[cfg(feature = "pruebas")]
        {
            let ms = self
                .fallas
                .pausa_antes_correo_ms
                .swap(0, std::sync::atomic::Ordering::SeqCst);
            if ms > 0 {
                self.fallas
                    .en_pausa
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                self.fallas
                    .en_pausa
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        // `enviando` con fencing, justo antes del SMTP: si el lease ya no es
        // de este worker, LeasePerdido y no se envía nada.
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        let entrega = tx.iniciar_envio_correo(&message_id).await?;
        tx.confirmar().await?;
        if entrega.estado != EstadoEntrega::Enviando {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        #[cfg(feature = "pruebas")]
        if Fallas::tomar(&self.fallas.antes_smtp) {
            return Err(Fallo::Caido);
        }
        c.message_id.clone_from(&entrega.message_id);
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
                // Primero `enviado` (autocommit: es un hecho, el SMTP lo
                // aceptó), luego el evento.
                self.store.marcar_correo_enviado(doc.id).await?;
                self.metricas.correo("enviado");
                tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entregado", intentos = entrega.intentos, "correo al adquirente enviado");
                let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.auditar(
                    &EventoAuditoria::nuevo(t.emisor_id, "documento.entrega", Some(doc.id))
                        .con("resultado", "enviado")
                        .con("canal", "correo")
                        .con("con_pdf", if con_pdf { "si" } else { "no" }),
                )
                .await?;
                tx.completar(&[]).await?;
                Ok(Resultado::Completado)
            }
            Err(e) => {
                let codigo = e.codigo();
                self.store.registrar_error_correo(doc.id, &codigo).await?;
                let espera = match e {
                    // Reintentar no lo arregla (destinatario, tamaño).
                    ErrorCorreo::Mensaje(_) => {
                        return self.fallar_entrega(t, &doc, &nit, &codigo).await;
                    }
                    ErrorCorreo::Transitorio(_) => espera_exponencial(
                        self.reglas.espera_correo,
                        self.reglas.espera_correo_max,
                        t.intento,
                    ),
                    // 5xx: casi siempre definitivo, pero un buzón lleno o
                    // una política del servidor pueden cambiar: se reintenta
                    // con la espera máxima hasta agotar los intentos.
                    ErrorCorreo::Permanente(_) => self.reglas.espera_correo_max,
                };
                self.metricas.correo("error");
                tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entrega_fallida", codigo = %codigo, "no se pudo enviar el correo; se reintenta");
                Ok(self.reprogramar(t, espera, &codigo).await)
            }
        }
    }

    /// Entrega de la factura de talonario (contingencia tipo 03).
    async fn entregar_contingencia(&self, t: &TrabajoOutbox) -> R<Resultado> {
        const CANAL: CanalEntrega = CanalEntrega::Contingencia;
        let doc = self.documento(t).await?;
        // Rechazada también se entrega: es la factura que se expidió y la
        // que cita la transcripción corregida.
        let ya_validada = doc.estado == EstadoDocumento::Aceptado;
        let ya_resuelta = self
            .store
            .entrega_en(CANAL, doc.id)
            .await?
            .is_some_and(|e| e.estado != EstadoEntrega::Enviando);
        if ya_validada || ya_resuelta || doc.clase != ClaseDocumento::Factura {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        let message_id = format!("<{}.contingencia@{}>", doc.id, self.reglas.dominio_correo);
        let nit = self.nit(t).await?;
        let xml = self
            .leer(&doc, TipoArtefacto::XmlFirmado)
            .await?
            .ok_or(Fallo::Dato("sin XML firmado"))?;
        let pdf = match self.leer(&doc, TipoArtefacto::PdfContingencia).await? {
            Some(p) => p,
            None => {
                let x = xml.clone();
                let nuevo = tokio::task::spawn_blocking(move || {
                    fe_pdf::representacion_talonario(&x).map_err(|_| "pdf de talonario")
                })
                .await
                .map_err(|_| Fallo::Tarea)?
                .map_err(Fallo::Dato)?;
                let (a, datos) = self
                    .subir(
                        &doc,
                        TipoArtefacto::PdfContingencia,
                        "talonario.pdf",
                        nuevo,
                        fe_pdf::TIPO_CONTENIDO,
                    )
                    .await?;
                let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.registrar_artefacto(&a).await?;
                tx.confirmar().await?;
                datos
            }
        };
        let auditar = |resultado: &'static str| {
            EventoAuditoria::nuevo(t.emisor_id, "documento.entrega_contingencia", Some(doc.id))
                .con("resultado", resultado)
        };
        let Some(destino) = self.store.correo_adquirente(doc.id, &self.pii).await? else {
            let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.registrar_sin_correo_en(CANAL, &message_id).await?;
            tx.auditar(&auditar("sin_correo")).await?;
            tx.completar(&[]).await?;
            self.metricas.correo("sin_correo");
            tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "sin_correo", "adquirente sin correo: entrega de talonario no aplica");
            return Ok(Resultado::Completado);
        };
        if !fe_domain::correo_valido(destino.expose_secret()) {
            return self
                .fallar_talonario(t, &doc, &nit, "correo-invalido-destinatario")
                .await;
        }
        let asunto = correo::asunto(&xml, self.reglas.linea_negocio.as_deref())
            .map_err(|_| Fallo::Dato("asunto"))?;
        let base = format!("talonario-{}", doc.numero);
        let mut c = Correo {
            destino,
            asunto,
            cuerpo: cuerpo_talonario(&doc),
            message_id: message_id.clone(),
            nombre_adjunto: format!("{base}.zip"),
            adjunto: Vec::new(),
        };
        let mensajero = Arc::clone(&self.procesamiento.mensajero);
        let armado = tokio::task::spawn_blocking(move || -> Result<Correo, ErrorCorreo> {
            c.adjunto = fe_dian::zip::empaquetar(&[(&format!("{base}.pdf"), &pdf)])
                .map_err(|_| ErrorCorreo::Mensaje("zip"))?;
            if mensajero.medir(&c)? > correo::MAX_MENSAJE {
                return Err(ErrorCorreo::Mensaje("correo mayor que 2 MB"));
            }
            Ok(c)
        })
        .await
        .map_err(|_| Fallo::Tarea)?;
        let mut c = match armado {
            Ok(c) => c,
            Err(e) => return self.fallar_talonario(t, &doc, &nit, &e.codigo()).await,
        };
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        let entrega = tx.iniciar_envio_correo_en(CANAL, &message_id).await?;
        tx.confirmar().await?;
        if entrega.estado != EstadoEntrega::Enviando {
            let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        c.message_id.clone_from(&entrega.message_id);
        let t0 = Instant::now();
        let r = self.procesamiento.mensajero.enviar(&c).await;
        self.metricas.latencia_smtp(t0.elapsed());
        drop(c);
        match r {
            Ok(()) => {
                self.store.marcar_correo_enviado_en(CANAL, doc.id).await?;
                self.metricas.correo("enviado");
                tracing::info!(cufe = %doc.cufe, nit_emisor = %nit, estado = "talonario_entregado", "factura de talonario enviada al adquirente");
                let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                tx.auditar(&auditar("enviado").con("canal", "correo"))
                    .await?;
                tx.completar(&[]).await?;
                Ok(Resultado::Completado)
            }
            Err(e) => {
                let codigo = e.codigo();
                self.store
                    .registrar_error_correo_en(CANAL, doc.id, &codigo)
                    .await?;
                let espera = match e {
                    ErrorCorreo::Mensaje(_) => {
                        return self.fallar_talonario(t, &doc, &nit, &codigo).await;
                    }
                    ErrorCorreo::Transitorio(_) => espera_exponencial(
                        self.reglas.espera_correo,
                        self.reglas.espera_correo_max,
                        t.intento,
                    ),
                    ErrorCorreo::Permanente(_) => self.reglas.espera_correo_max,
                };
                self.metricas.correo("error");
                tracing::warn!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entrega_fallida", codigo = %codigo, "no se pudo enviar el talonario; se reintenta");
                Ok(self.reprogramar(t, espera, &codigo).await)
            }
        }
    }

    /// Como [`Self::fallar_entrega`], para la entrega del talonario.
    async fn fallar_talonario(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        codigo: &str,
    ) -> R<Resultado> {
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "documento.entrega_contingencia", Some(doc.id))
                .con("resultado", "fallida")
                .con("codigo", codigo.chars().take(100).collect::<String>()),
        )
        .await?;
        tx.fallar(codigo).await?;
        self.metricas.correo("fallida");
        tracing::error!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entrega_fallida", codigo, "entrega de talonario no reintentable: evento fallido");
        Ok(Resultado::Fallido)
    }

    /// Entrega imposible de completar reintentando: evento fallido (sin
    /// reintentos), auditado; la API la muestra como `fallida`.
    async fn fallar_entrega(
        &self,
        t: &TrabajoOutbox,
        doc: &DocumentoGuardado,
        nit: &str,
        codigo: &str,
    ) -> R<Resultado> {
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "documento.entrega", Some(doc.id))
                .con("resultado", "fallida")
                .con("codigo", codigo.chars().take(100).collect::<String>()),
        )
        .await?;
        tx.fallar(codigo).await?;
        self.metricas.correo("fallida");
        tracing::error!(cufe = %doc.cufe, nit_emisor = %nit, estado = "entrega_fallida", codigo, "entrega no reintentable: evento fallido (corregir y reencolar)");
        Ok(Resultado::Fallido)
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
        // Si un intento anterior ya subió un AR (el de SendBillSync), se
        // conserva ese aunque el de GetStatus difiera.
        let (a, ar) = self
            .guardar_ar(doc, &resp)
            .await?
            .ok_or(Fallo::Dato("sin ApplicationResponse"))?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.registrar_artefacto(&a).await?;
        tx.confirmar().await?;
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
        id_ad: &str,
    ) -> R<(Vec<u8>, Vec<u8>)> {
        let pdf = self.leer(doc, TipoArtefacto::Pdf).await?;
        let ad = self.leer(doc, TipoArtefacto::AttachedDocument).await?;
        if let (Some(p), Some(a)) = (&pdf, &ad) {
            return Ok((p.clone(), a.clone()));
        }
        let xml_v = xml.to_vec();
        let ar_v = ar.to_vec();
        // AE04b (pág. 264): `cbc:ID` es el consecutivo propio del
        // generador, no el número de la factura: se usa el nombre `ad…`
        // asignado (NIT, proveedor, año y consecutivo hexadecimal por
        // emisor), único y estable entre reintentos.
        let id_ad = id_ad.to_owned();
        let firmador = Arc::clone(&self.procesamiento.firmador);
        let (pdf_n, ad_n) = tokio::task::spawn_blocking(move || -> Result<_, &'static str> {
            let pdf = fe_pdf::representacion(&xml_v, Some(&ar_v)).map_err(|_| "pdf")?;
            let v = fe_ubl::attached::leer_validacion(&ar_v).map_err(|_| "ApplicationResponse")?;
            let ad = fe_ubl::attached::generar_attached_document(&xml_v, &ar_v, &id_ad, v.instante)
                .map_err(|_| "AttachedDocument")?
                .firmar(firmador.as_ref())
                .map_err(|_| "firma del AttachedDocument")?;
            Ok((pdf, ad))
        })
        .await
        .map_err(|_| Fallo::Tarea)?
        .map_err(Fallo::Dato)?;
        let mut nuevos = Vec::new();
        // Si el objeto ya existía con otros bytes, `subir` devuelve el
        // guardado: se registra y se envía ese.
        let pdf = match pdf {
            Some(p) => p,
            None => {
                let (a, datos) = self
                    .subir(
                        doc,
                        TipoArtefacto::Pdf,
                        "representacion.pdf",
                        pdf_n,
                        fe_pdf::TIPO_CONTENIDO,
                    )
                    .await?;
                nuevos.push(a);
                datos
            }
        };
        let ad = match ad {
            Some(a) => a,
            None => {
                let (a, datos) = self
                    .subir(
                        doc,
                        TipoArtefacto::AttachedDocument,
                        "attached-document.xml",
                        ad_n,
                        "application/xml",
                    )
                    .await?;
                // Un AD que ya estaba en el almacén (intento anterior) solo
                // se usa si contiene exactamente este XML y este AR, y el AR
                // valida este CUFE: nunca se entrega uno ajeno.
                if let Err(motivo) = attached_coincide(&datos, xml, ar, &doc.cufe) {
                    tracing::error!(cufe = %doc.cufe, codigo = motivo, "el AttachedDocument guardado no corresponde al documento");
                    return Err(Fallo::Dato("AttachedDocument guardado ajeno"));
                }
                nuevos.push(a);
                datos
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

/// `Ok` si el `AttachedDocument` `ad` contiene exactamente `xml` y `ar`
/// (sus dos CDATA) y el AR valida `cufe`.
///
/// # Errors
/// Motivo (código corto).
pub fn attached_coincide(ad: &[u8], xml: &[u8], ar: &[u8], cufe: &str) -> Result<(), &'static str> {
    let (x, a) = fe_ubl::attached::contenidos(ad).map_err(|_| "ad-ilegible")?;
    if x != xml || a != ar {
        return Err("ad-contenido-distinto");
    }
    let v = fe_ubl::attached::leer_validacion(&a).map_err(|_| "ar-ilegible")?;
    if v.uuid.as_deref() != Some(cufe) {
        return Err("ar-cufe-distinto");
    }
    Ok(())
}

/// Arma el correo (§9.1): ZIP con `ad….xml` y `ad….pdf`; si el **mensaje
/// completo** (MIME, base64 incluido, medido con `medir`) pasa de
/// [`correo::MAX_MENSAJE`], el ZIP va sin el PDF (opcional). Devuelve el
/// correo y si lleva el PDF. Si aun sin PDF no cabe:
/// [`ErrorCorreo::Mensaje`] (no reintentable). Síncrono: en
/// `spawn_blocking`.
///
/// # Errors
/// [`ErrorCorreo::Mensaje`].
fn armar_correo(
    base: &str,
    ad: &[u8],
    pdf: &[u8],
    mut c: Correo,
    medir: &dyn Fn(&Correo) -> Result<usize, ErrorCorreo>,
) -> Result<(Correo, bool), ErrorCorreo> {
    let n_xml = format!("{base}.xml");
    let n_pdf = format!("{base}.pdf");
    c.adjunto = fe_dian::zip::empaquetar(&[(&n_xml, ad), (&n_pdf, pdf)])
        .map_err(|_| ErrorCorreo::Mensaje("zip"))?;
    if medir(&c)? <= correo::MAX_MENSAJE {
        return Ok((c, true));
    }
    c.adjunto =
        fe_dian::zip::empaquetar(&[(&n_xml, ad)]).map_err(|_| ErrorCorreo::Mensaje("zip"))?;
    if medir(&c)? <= correo::MAX_MENSAJE {
        return Ok((c, false));
    }
    Err(ErrorCorreo::Mensaje("correo mayor que 2 MB"))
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

fn cuerpo_talonario(doc: &DocumentoGuardado) -> String {
    format!(
        "Adjuntamos la factura de venta {} expedida en contingencia por un inconveniente tecnológico de nuestro sistema de facturación electrónica (factura de talonario).\r\n\r\nCuando el inconveniente se supere, la transcribiremos como factura electrónica tipo 03 y la transmitiremos a la DIAN dentro del plazo legal; entonces recibirá el documento electrónico validado.\r\nCUDE: {}\r\n",
        doc.numero, doc.cufe
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attached_guardado_debe_coincidir() {
        let ar = |uuid: &str| {
            format!(
                "<ApplicationResponse xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2\" xmlns:cbc=\"urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2\" xmlns:cac=\"urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2\"><cbc:IssueDate>2026-12-21</cbc:IssueDate><cbc:IssueTime>10:00:00-05:00</cbc:IssueTime><cac:DocumentResponse><cac:Response><cbc:ResponseCode>02</cbc:ResponseCode></cac:Response><cac:DocumentReference><cbc:ID>F1</cbc:ID><cbc:UUID>{uuid}</cbc:UUID></cac:DocumentReference></cac:DocumentResponse></ApplicationResponse>"
            )
            .into_bytes()
        };
        let ad = |xml: &[u8], ar: &[u8]| {
            let mut v = b"<AttachedDocument><a><![CDATA[".to_vec();
            v.extend_from_slice(xml);
            v.extend_from_slice(b"]]></a><b><![CDATA[");
            v.extend_from_slice(ar);
            v.extend_from_slice(b"]]></b></AttachedDocument>");
            v
        };
        let cufe = "ab".repeat(48);
        let xml = b"<Invoice/>".as_slice();
        let bueno = ar(&cufe);
        assert_eq!(
            attached_coincide(&ad(xml, &bueno), xml, &bueno, &cufe),
            Ok(())
        );
        assert_eq!(
            attached_coincide(&ad(b"<Invoice>otra</Invoice>", &bueno), xml, &bueno, &cufe),
            Err("ad-contenido-distinto")
        );
        let ajeno = ar(&"cd".repeat(48));
        assert_eq!(
            attached_coincide(&ad(xml, &ajeno), xml, &ajeno, &cufe),
            Err("ar-cufe-distinto")
        );
        assert!(attached_coincide(b"<x/>", xml, &bueno, &cufe).is_err());
    }

    #[test]
    fn backoff() {
        let b = Duration::from_secs(30);
        let m = Duration::from_secs(600);
        assert_eq!(espera_exponencial(b, m, 1), b);
        assert_eq!(espera_exponencial(b, m, 2), Duration::from_secs(60));
        assert_eq!(espera_exponencial(b, m, 20), m);
        assert_eq!(espera_exponencial(b, m, 0), b);
    }

    /// Bytes pseudoaleatorios deterministas (no comprimibles: el ZIP no
    /// los achica).
    fn ruido(n: usize, semilla: u64) -> Vec<u8> {
        let mut x = semilla | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    fn plantilla() -> Correo {
        Correo {
            destino: secrecy::SecretString::from("persona@example.com"),
            asunto: "900;Emisor;SETP1;01;Emisor".into(),
            cuerpo: "Adjuntamos".into(),
            message_id: "<a@fe.example.com>".into(),
            nombre_adjunto: "ad0.zip".into(),
            adjunto: Vec::new(),
        }
    }

    fn medir_mime(c: &Correo) -> Result<usize, ErrorCorreo> {
        let r: lettre::message::Mailbox = "fe@example.com"
            .parse()
            .map_err(|_| ErrorCorreo::Mensaje("remitente"))?;
        Ok(correo::mensaje(&r, c)?.formatted().len())
    }

    #[test]
    fn el_tope_de_2_mb_se_mide_sobre_el_mensaje_y_cae_el_pdf() {
        let ad = b"<AttachedDocument/>".to_vec();
        // PDF chico: va completo.
        let (c, con_pdf) = armar_correo("ad0", &ad, b"%PDF-1.4", plantilla(), &medir_mime)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(con_pdf);
        assert_eq!(
            fe_dian::zip::desempaquetar(&c.adjunto, &fe_dian::zip::LimitesZip::default())
                .map(|v| v.len())
                .ok(),
            Some(2)
        );
        // PDF de 1,6 MB: el ZIP cabe en 2 MB pero el mensaje (base64, +33 %)
        // no; se envía sin el PDF.
        let pdf = ruido(1_600_000, 7);
        let (c, con_pdf) = armar_correo("ad0", &ad, &pdf, plantilla(), &medir_mime)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!con_pdf);
        let solo =
            fe_dian::zip::empaquetar(&[("ad0.xml", ad.as_slice()), ("ad0.pdf", pdf.as_slice())])
                .unwrap_or_default();
        assert!(solo.len() < correo::MAX_MENSAJE, "el ZIP solo sí cabía");
        assert!(medir_mime(&c).unwrap_or(usize::MAX) <= correo::MAX_MENSAJE);
        // Ni sin el PDF cabe: error no reintentable.
        let ad_grande = ruido(1_700_000, 9);
        let e = armar_correo("ad0", &ad_grande, &pdf, plantilla(), &medir_mime).err();
        assert!(matches!(e, Some(ErrorCorreo::Mensaje(_))), "{e:?}");
    }
}
