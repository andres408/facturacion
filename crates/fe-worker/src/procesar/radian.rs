//! Eventos RADIAN y buzón de recepción en el worker (Fase 6A).
//!
//! # `enviar_evento`
//!
//! Misma disciplina que `enviar_dian`: `firmado → enviado` se confirma
//! **antes** de `SendEventUpdateStatus` (§7.13, pág. 348-352); si el
//! proceso muere después, quien retome encuentra `enviado` y consulta con
//! `GetStatus` por el CUDE en vez de reenviar. Aceptado → AR al almacén y
//! `aceptado`; rechazado (p. ej. orden LGC, CUDE AAD06) → `rechazado` con
//! las reglas en la auditoría; duplicado (90), timeout, 5xx o circuito →
//! `incierto` y el mismo evento se reprograma para reconciliar con
//! `GetStatus`. Solo tras `reenviar_tras` "no encontrado" **seguidos** se
//! reenvía (`incierto → enviado`).
//!
//! "Evento registrado previamente" (`LGC01`, pág. 598; `LGC20`, pág. 600;
//! el reenvío de un evento ya registrado, pág. 349) **no** es un rechazo
//! final: tras un envío incierto puede ser nuestro propio evento. Queda
//! `incierto` con código `LGC01` y se concilia con `GetStatus`: si la DIAN
//! lo encuentra, `aceptado`; si tras `reenviar_tras` consultas seguidas no
//! lo conoce, el registrado es **otro** evento del mismo tipo y este queda
//! `rechazado` (`LGC01`), sin volver a reenviarlo.
//!
//! **Advertencia (pág. 339):** el anexo describe `GetStatus` por CUFE o
//! `trackId`, no por CUDE de un evento. La conciliación por CUDE se
//! validó solo contra el simulador; confirmarla en habilitación antes de
//! producción (pendiente).
//!
//! El XML va con el nombre de §6.5.7 (pág. 303-304): `ar` + NIT + PPP +
//! año + consecutivo hexadecimal `ar` del emisor (`consecutivos_archivo`),
//! asignado una vez y reutilizado en los reintentos.
//!
//! # `validar_recibido`
//!
//! El CUFE de una factura de proveedor no se puede recalcular (exige su
//! clave técnica): se confirma con `GetStatus` por CUFE y, además, el
//! **contenido**: `GetXmlByDocumentKey` (§7.14, pág. 353-354) devuelve la
//! factura que tiene la DIAN para ese CUFE y se compara con la recibida
//! ([`fe_ubl::recepcion::mismo_documento`]: bytes, o raíz + CUFE +
//! digest firmado del documento). Así un CUFE real de otra factura con
//! contenido alterado no pasa. Coinciden → `validado` (habilita los
//! eventos); distinta → `invalido` (`xml-distinto`); rechazada o
//! desconocida para la DIAN (`reenviar_tras` consultas seguidas) →
//! `invalido`. Si la DIAN no entrega el XML (p. ej. `205`) se reintenta
//! con espera y, agotados los intentos, el trabajo queda fallido y el
//! documento `recibido` (sin eventos: falla cerrado).
//!
//! **Advertencia:** la DIAN real puede no responder `GetStatus` por CUFE de
//! documentos de otro emisor desde el software del adquirente (pág. 354
//! dice que `GetXmlByDocumentKey` exige que el certificado sea del emisor
//! **o del receptor**); validarlo en habilitación antes de producción
//! (pendiente).
//!
//! # `aceptacion_tacita`
//!
//! La encola el barrido ([`barrer_tacitas`]) para facturas propias con un
//! `032` del adquirente y sin `031`/`033`. El handler revalida el plazo con
//! el reloj del contexto (inyectable en pruebas) y el calendario de días
//! hábiles; el plazo corre desde el mayor entre el `IssueTime` del `032` y
//! su registro local (LGC14, pág. 600: "después de la transmisión"); antes
//! de vencer, se reprograma al fin del plazo. Luego:
//! número de evento (sentencia autónoma), generación y firma en
//! `spawn_blocking` con el PIN del emisor, subida y, en una transacción con
//! la factura bloqueada, se revalida el orden y se registra la `034` (y se
//! encola su `enviar_evento`). Si mientras tanto llegó un `031`/`033`, no
//! se registra nada (el XML firmado queda huérfano en el almacén; el número
//! de evento queda sin usar: los eventos no tienen rango autorizado).

use std::sync::Arc;
use std::time::Duration;

use fe_crypto::xades::OpcionesFirma;
use fe_dian::proveedor::{ProveedorSecretos, SecretosMemoria};
use fe_dian::{DocumentoFirmado, ErrorDian, RespuestaDian};
use fe_domain::radian::{ErrorRadian, Plazos, TipoEvento, fin_plazo_aceptacion, validar_evento};
use fe_domain::{FechaHora, Tercero};
use fe_store::almacen::ErrorAlmacen;
use fe_store::auditoria::EventoAuditoria;
use fe_store::outbox::TrabajoOutbox;
use fe_store::radian::{
    Direccion, EstadoEvento, EstadoRecibido, EventoRadian, NuevoEventoRadian, historial,
};
use fe_store::{EstadoDocumento, Store};
use fe_ubl::evento::{DatosEvento, ParteEvento, ReferenciaEvento, generar_evento, nota_tacita};
use fe_ubl::recepcion::mismo_documento;
use secrecy::ExposeSecret as _;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Contexto, Fallo, R, Resultado, espera_exponencial, sha256};

/// Reloj del worker (inyectable en pruebas).
pub type Reloj = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Dependencias de RADIAN del contexto.
#[derive(Clone)]
pub struct ConfigRadian {
    /// SoftwareID y PIN de cada emisor (CUDE de la `034`).
    pub secretos: Arc<dyn ProveedorSecretos>,
    /// Plazo de la aceptación tácita.
    pub plazos: Plazos,
    /// Reloj.
    pub reloj: Reloj,
}

impl Default for ConfigRadian {
    fn default() -> Self {
        Self {
            secretos: Arc::new(SecretosMemoria::default()),
            plazos: Plazos::default(),
            reloj: Arc::new(OffsetDateTime::now_utc),
        }
    }
}

impl std::fmt::Debug for ConfigRadian {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigRadian")
            .field("plazos", &self.plazos)
            .finish_non_exhaustive()
    }
}

/// `codigo_dian` de un evento que la DIAN dio por "registrado
/// previamente" (pendiente de conciliar).
const CODIGO_PREVIO: &str = "LGC01";

/// Resultado de comparar una factura recibida con la de la DIAN.
enum Comparacion {
    /// Igual (código de `GetXmlByDocumentKey`).
    Igual(String),
    /// Distinta (motivo corto).
    Distinta(&'static str),
    /// La DIAN no la entregó (código).
    NoDisponible(String),
    /// Error de la consulta (red, 5xx, circuito: código).
    Error(String),
}

/// Consecutivo de `EV<n>` (0 si no tiene la forma).
fn numero_evento(n: &str) -> u64 {
    n.strip_prefix(fe_store::radian::PREFIJO_EVENTO)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0)
}

fn carpeta(llave_xml: &str) -> R<&str> {
    llave_xml
        .rsplit_once('/')
        .map(|(c, _)| c)
        .ok_or(Fallo::Dato("llave del evento"))
}

/// Barrido de la aceptación tácita: encola `aceptacion_tacita` para las
/// facturas cuyo plazo venció según `plazos` y `ahora`. Devuelve cuántas
/// encoló.
///
/// # Errors
/// [`fe_store::ErrorStore`].
pub async fn barrer_tacitas(
    store: &Store,
    plazos: &Plazos,
    ahora: OffsetDateTime,
) -> Result<usize, fe_store::ErrorStore> {
    let mut n = 0;
    for (doc, _emisor, recibo) in store.candidatos_tacita(500).await? {
        if ahora >= plazos.calendario.fin_plazo(recibo, plazos.dias_habiles)
            && store.encolar_tacita(doc).await?
        {
            n += 1;
        }
    }
    Ok(n)
}

impl Contexto {
    async fn evento(&self, t: &TrabajoOutbox) -> R<EventoRadian> {
        let id = t
            .evento_radian_id
            .ok_or(Fallo::Dato("trabajo sin evento"))?;
        self.store
            .evento_radian(t.emisor_id, id)
            .await?
            .ok_or(Fallo::Dato("evento inexistente"))
    }

    async fn completar_sin_accion(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.completar(&[]).await?;
        Ok(Resultado::Completado)
    }

    // ------------------------------------------------------------------
    // enviar_evento
    // ------------------------------------------------------------------

    pub(super) async fn enviar_evento(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let ev = self.evento(t).await?;
        match ev.estado {
            EstadoEvento::Firmado => {}
            EstadoEvento::Enviado | EstadoEvento::Incierto => {
                if ev.estado == EstadoEvento::Enviado {
                    tracing::warn!(cude = %ev.cude, estado = "enviado", "envío de evento retomado; se consulta GetStatus antes de reenviar");
                }
                return self.consultar_evento(t, &ev).await;
            }
            EstadoEvento::Aceptado | EstadoEvento::Rechazado | EstadoEvento::Registrado => {
                return self.completar_sin_accion(t).await;
            }
        }
        if self.procesamiento.dian.estado_circuito() == fe_dian::EstadoCircuito::Abierto {
            return Ok(self
                .reprogramar(t, self.reglas.espera_error, "circuito-abierto")
                .await);
        }
        // Orden de transmisión: la DIAN valida el orden (LGC01-LGC14) con
        // lo que ya recibió; un evento anterior del mismo documento que aún
        // no tiene respuesta final se espera (si no, el `032` podría llegar
        // antes que el `030`).
        // Con espera exponencial (30 s → 10 min en 20 intentos ≈ 2,5 h): si
        // el previo sigue sin respuesta final, este queda fallido y el
        // operador lo reencola.
        if self.hay_previo_pendiente(&ev).await? {
            let espera = espera_exponencial(
                self.reglas.espera_consulta,
                self.reglas.espera_consulta_max,
                t.intento,
            );
            return Ok(self.reprogramar(t, espera, "evento-previo-pendiente").await);
        }
        let firmado = self.evento_firmado(t, &ev).await?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.transicionar_evento(EstadoEvento::Firmado, EstadoEvento::Enviado, None)
            .await?;
        tx.confirmar().await?;
        let r = self.send_event(&firmado).await;
        self.registrar_envio_evento(t, &ev, EstadoEvento::Enviado, r)
            .await
    }

    async fn hay_previo_pendiente(&self, ev: &EventoRadian) -> R<bool> {
        let todos = match (ev.recibido_id, ev.documento_id) {
            (Some(r), _) => self.store.eventos_de_recibido(r).await?,
            (None, Some(d)) => self.store.eventos_de_documento(d).await?,
            (None, None) => return Err(Fallo::Dato("evento sin objetivo")),
        };
        let clave = |e: &EventoRadian| (e.emitido_en, numero_evento(&e.numero));
        Ok(todos.iter().any(|e| {
            e.id != ev.id
                && e.direccion == Direccion::Emitido
                && matches!(
                    e.estado,
                    EstadoEvento::Firmado | EstadoEvento::Enviado | EstadoEvento::Incierto
                )
                && clave(e) < clave(ev)
        }))
    }

    async fn evento_firmado(&self, t: &TrabajoOutbox, ev: &EventoRadian) -> R<DocumentoFirmado> {
        let xml = self
            .almacen
            .leer(&ev.llave_xml)
            .await
            .map_err(|_| Fallo::Almacen("lectura".into()))?;
        if sha256(&xml).as_slice() != ev.sha256_xml.as_slice() {
            tracing::error!(cude = %ev.cude, "evento alterado en el almacén: SHA-256 distinto");
            return Err(Fallo::Dato("evento alterado"));
        }
        let nombre = match &ev.archivo_nombre {
            Some(n) => n.clone(),
            None => {
                let nit = self.nit(t).await?;
                let anio = ev.emitido_en.to_offset(fe_domain::OFFSET_COLOMBIA).year();
                let ppp = self.reglas.ppp.clone();
                self.store
                    .nombre_archivo_evento(ev.id, anio, move |c| {
                        fe_dian::nombres::NombreArchivo::nuevo(
                            fe_dian::nombres::TipoArchivo::ApplicationResponse,
                            &nit,
                            &ppp,
                            anio,
                            c,
                        )
                        .ok()
                        .map(|n| n.archivo())
                    })
                    .await?
            }
        };
        DocumentoFirmado::nuevo(&nombre, xml).map_err(|_| Fallo::Dato("evento ilegible"))
    }

    async fn send_event(&self, d: &DocumentoFirmado) -> Result<RespuestaDian, ErrorDian> {
        let t0 = std::time::Instant::now();
        let r = self.procesamiento.dian.send_event_update_status(d).await;
        self.metricas
            .latencia_dian("SendEventUpdateStatus", t0.elapsed());
        r
    }

    async fn registrar_envio_evento(
        &self,
        t: &TrabajoOutbox,
        ev: &EventoRadian,
        de: EstadoEvento,
        r: Result<RespuestaDian, ErrorDian>,
    ) -> R<Resultado> {
        #[cfg(feature = "pruebas")]
        if super::Fallas::tomar(&self.fallas.tras_dian) {
            return Err(Fallo::Caido);
        }
        match r {
            Ok(resp) => self.evento_aceptado(t, ev, de, &resp).await,
            Err(ErrorDian::Rechazado(resp)) if resp.es_duplicado() => {
                self.evento_incierto(t, ev, de, "duplicado", None, Duration::ZERO)
                    .await
            }
            // "Evento registrado previamente": se concilia (ver el módulo).
            Err(ErrorDian::Rechazado(resp)) if resp.es_evento_previo() => {
                self.evento_incierto(
                    t,
                    ev,
                    de,
                    "evento-previo",
                    Some(CODIGO_PREVIO),
                    self.reglas.espera_consulta,
                )
                .await
            }
            Err(ErrorDian::Rechazado(resp)) => self.evento_rechazado(t, ev, de, &resp).await,
            Err(e) => {
                let c = e.codigo();
                self.evento_incierto(t, ev, de, &c, None, self.reglas.espera_consulta)
                    .await
            }
        }
    }

    /// Sube el AR del evento (si viene) y devuelve (llave, SHA-256).
    async fn subir_ar_evento(
        &self,
        ev: &EventoRadian,
        resp: &RespuestaDian,
    ) -> R<Option<(String, [u8; 32])>> {
        let Some(ar) = resp.application_response.clone() else {
            return Ok(None);
        };
        if ev.llave_ar.is_some() {
            return Ok(None);
        }
        let llave = format!("{}/application-response.xml", carpeta(&ev.llave_xml)?);
        let datos = match self
            .almacen
            .guardar(&llave, ar.clone(), "application/xml")
            .await
        {
            Ok(()) => ar,
            Err(ErrorAlmacen::YaExiste) => self
                .almacen
                .leer(&llave)
                .await
                .map_err(|_| Fallo::Almacen("lectura".into()))?,
            Err(_) => return Err(Fallo::Almacen("escritura".into())),
        };
        Ok(Some((llave, sha256(&datos))))
    }

    async fn evento_aceptado(
        &self,
        t: &TrabajoOutbox,
        ev: &EventoRadian,
        de: EstadoEvento,
        resp: &RespuestaDian,
    ) -> R<Resultado> {
        let ar = self.subir_ar_evento(ev, resp).await?;
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if let Some((llave, sha)) = &ar {
            tx.registrar_ar_evento(llave, sha).await?;
        }
        tx.transicionar_evento(de, EstadoEvento::Aceptado, Some(&resp.codigo_texto))
            .await?;
        tx.completar(&[]).await?;
        self.metricas.respuesta_dian("aceptado");
        tracing::info!(cude = %ev.cude, tipo = ev.tipo.codigo(), estado = "aceptado", codigo = %resp.codigo_texto, "evento RADIAN aceptado por la DIAN");
        Ok(Resultado::Completado)
    }

    async fn evento_rechazado(
        &self,
        t: &TrabajoOutbox,
        ev: &EventoRadian,
        de: EstadoEvento,
        resp: &RespuestaDian,
    ) -> R<Resultado> {
        let ar = self.subir_ar_evento(ev, resp).await?;
        let reglas = resp.reglas_rechazo().join(",");
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if let Some((llave, sha)) = &ar {
            tx.registrar_ar_evento(llave, sha).await?;
        }
        tx.transicionar_evento(de, EstadoEvento::Rechazado, Some(&resp.codigo_texto))
            .await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "radian.rechazo", Some(ev.id))
                .con("codigo_dian", resp.codigo_texto.clone())
                .con("reglas", reglas.chars().take(500).collect::<String>()),
        )
        .await?;
        tx.completar(&[]).await?;
        self.metricas.respuesta_dian("rechazado");
        tracing::warn!(cude = %ev.cude, tipo = ev.tipo.codigo(), estado = "rechazado", codigo = %resp.codigo_texto, reglas = %reglas, "evento RADIAN rechazado por la DIAN");
        Ok(Resultado::Completado)
    }

    async fn evento_incierto(
        &self,
        t: &TrabajoOutbox,
        ev: &EventoRadian,
        de: EstadoEvento,
        codigo: &str,
        codigo_dian: Option<&str>,
        espera: Duration,
    ) -> R<Resultado> {
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        if de != EstadoEvento::Incierto {
            tx.transicionar_evento(de, EstadoEvento::Incierto, codigo_dian)
                .await?;
        }
        let r = tx.reprogramar(espera, codigo).await?;
        self.metricas.respuesta_dian("incierto");
        tracing::warn!(cude = %ev.cude, tipo = ev.tipo.codigo(), estado = "incierto", codigo, "resultado del evento incierto; se reconcilia con GetStatus");
        Ok(match r {
            fe_store::outbox::Reprogramado::Reintentar => Resultado::Reintento,
            fe_store::outbox::Reprogramado::Fallido => Resultado::Fallido,
        })
    }

    async fn consultar_evento(&self, t: &TrabajoOutbox, ev: &EventoRadian) -> R<Resultado> {
        let espera = espera_exponencial(
            self.reglas.espera_consulta,
            self.reglas.espera_consulta_max,
            t.intento,
        );
        match self.get_status(&ev.cude).await {
            Ok(resp) => self.evento_aceptado(t, ev, ev.estado, &resp).await,
            Err(ErrorDian::Rechazado(resp)) => self.evento_rechazado(t, ev, ev.estado, &resp).await,
            Err(ErrorDian::NoEncontrado { .. }) if ev.estado == EstadoEvento::Incierto => {
                let n = self
                    .store
                    .sumar_no_encontrado(t.id, &self.id_worker)
                    .await?;
                if n >= self.reglas.reenviar_tras
                    && ev.codigo_dian.as_deref() == Some(CODIGO_PREVIO)
                {
                    return self.evento_previo_ajeno(t, ev).await;
                }
                if n >= self.reglas.reenviar_tras {
                    tracing::warn!(cude = %ev.cude, estado = "incierto", no_encontrado = n, "la DIAN no conoce el evento tras varias consultas seguidas; se reenvía");
                    let firmado = self.evento_firmado(t, ev).await?;
                    let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
                    tx.transicionar_evento(EstadoEvento::Incierto, EstadoEvento::Enviado, None)
                        .await?;
                    tx.confirmar().await?;
                    self.store
                        .reiniciar_no_encontrado(t.id, &self.id_worker)
                        .await?;
                    let r = self.send_event(&firmado).await;
                    return self
                        .registrar_envio_evento(t, ev, EstadoEvento::Enviado, r)
                        .await;
                }
                Ok(self.reprogramar(t, espera, "no-encontrado").await)
            }
            Err(e) => {
                if ev.estado == EstadoEvento::Enviado {
                    return self
                        .evento_incierto(t, ev, EstadoEvento::Enviado, &e.codigo(), None, espera)
                        .await;
                }
                if matches!(e, ErrorDian::Procesando) {
                    self.store
                        .reiniciar_no_encontrado(t.id, &self.id_worker)
                        .await?;
                }
                Ok(self.reprogramar(t, espera, &e.codigo()).await)
            }
        }
    }

    /// `LGC01` sin confirmación: la DIAN no conoce **este** evento (por
    /// CUDE) tras varias consultas seguidas; el registrado es otro del
    /// mismo tipo. Rechazo final, sin reenvío.
    async fn evento_previo_ajeno(&self, t: &TrabajoOutbox, ev: &EventoRadian) -> R<Resultado> {
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.transicionar_evento(
            EstadoEvento::Incierto,
            EstadoEvento::Rechazado,
            Some(CODIGO_PREVIO),
        )
        .await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "radian.rechazo", Some(ev.id))
                .con("codigo_dian", CODIGO_PREVIO)
                .con("reglas", "LGC01: otro evento del mismo tipo ya registrado"),
        )
        .await?;
        tx.completar(&[]).await?;
        self.metricas.respuesta_dian("rechazado");
        tracing::warn!(cude = %ev.cude, tipo = ev.tipo.codigo(), estado = "rechazado", codigo = CODIGO_PREVIO, "evento registrado previamente por otro: la DIAN no conoce este CUDE");
        Ok(Resultado::Completado)
    }

    // ------------------------------------------------------------------
    // validar_recibido
    // ------------------------------------------------------------------

    pub(super) async fn validar_recibido(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let id = t.recibido_id.ok_or(Fallo::Dato("trabajo sin recibido"))?;
        let d = self
            .store
            .documento_recibido(t.emisor_id, id)
            .await?
            .ok_or(Fallo::Dato("recibido inexistente"))?;
        if d.estado != EstadoRecibido::Recibido {
            return self.completar_sin_accion(t).await;
        }
        let espera = espera_exponencial(
            self.reglas.espera_consulta,
            self.reglas.espera_consulta_max,
            t.intento,
        );
        let (estado, codigo) = match self.get_status(&d.cufe).await {
            Ok(_) => match self.comparar_con_dian(&d).await {
                Ok(Comparacion::Igual(c)) => (EstadoRecibido::Validado, c),
                Ok(Comparacion::Distinta(motivo)) => {
                    tracing::warn!(cufe = %d.cufe, estado = "invalido", codigo = motivo, "la factura recibida no coincide con la que tiene la DIAN para ese CUFE");
                    (EstadoRecibido::Invalido, "xml-distinto".to_owned())
                }
                Ok(Comparacion::NoDisponible(c)) => {
                    return Ok(self
                        .reprogramar(t, espera, &format!("xml-no-disponible-{c}"))
                        .await);
                }
                Ok(Comparacion::Error(c)) => return Ok(self.reprogramar(t, espera, &c).await),
                Err(f) => return Err(f),
            },
            Err(ErrorDian::Rechazado(resp)) => (EstadoRecibido::Invalido, resp.codigo_texto),
            Err(ErrorDian::NoEncontrado { .. }) => {
                let n = self
                    .store
                    .sumar_no_encontrado(t.id, &self.id_worker)
                    .await?;
                if n < self.reglas.reenviar_tras {
                    return Ok(self.reprogramar(t, espera, "no-encontrado").await);
                }
                (EstadoRecibido::Invalido, "no-encontrado".to_owned())
            }
            Err(e) => return Ok(self.reprogramar(t, espera, &e.codigo()).await),
        };
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        tx.resolver_recibido(estado, Some(&codigo)).await?;
        tx.completar(&[]).await?;
        tracing::info!(cufe = %d.cufe, estado = estado.as_str(), codigo = %codigo, "documento recibido verificado con la DIAN");
        Ok(Resultado::Completado)
    }

    /// Compara la factura recibida (almacén, con su SHA-256) con la que
    /// devuelve `GetXmlByDocumentKey` para su CUFE.
    async fn comparar_con_dian(&self, d: &fe_store::radian::DocumentoRecibido) -> R<Comparacion> {
        let t0 = std::time::Instant::now();
        let r = self
            .procesamiento
            .dian
            .get_xml_by_document_key(&d.cufe)
            .await;
        self.metricas
            .latencia_dian("GetXmlByDocumentKey", t0.elapsed());
        let r = match r {
            Ok(r) => r,
            Err(e) => return Ok(Comparacion::Error(e.codigo())),
        };
        let Some(dian) = r.xml.filter(|_| r.codigo == "100" || r.codigo == "Ok") else {
            let c: String = r
                .codigo
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(8)
                .collect();
            return Ok(Comparacion::NoDisponible(c));
        };
        let recibida = self
            .almacen
            .leer(&d.llave_xml)
            .await
            .map_err(|_| Fallo::Almacen("lectura".into()))?;
        if sha256(&recibida).as_slice() != d.sha256_xml.as_slice() {
            tracing::error!(cufe = %d.cufe, "factura recibida alterada en el almacén: SHA-256 distinto");
            return Err(Fallo::Dato("factura recibida alterada"));
        }
        let res = tokio::task::spawn_blocking(move || mismo_documento(&recibida, &dian))
            .await
            .map_err(|_| Fallo::Tarea)?;
        Ok(match res {
            Ok(()) => Comparacion::Igual(r.codigo),
            Err(m) => Comparacion::Distinta(m),
        })
    }

    // ------------------------------------------------------------------
    // aceptacion_tacita
    // ------------------------------------------------------------------

    pub(super) async fn aceptacion_tacita(&self, t: &TrabajoOutbox) -> R<Resultado> {
        let doc = self.documento(t).await?;
        if doc.estado != EstadoDocumento::Aceptado {
            return self.completar_sin_accion(t).await;
        }
        // Ya encolada al abrirse la contingencia: el barrido la vuelve a
        // encolar tras el restablecimiento.
        if self.store.periodo_abierto(t.emisor_id).await?.is_some() {
            return self.completar_sin_accion(t).await;
        }
        let previos = self.store.eventos_de_documento(doc.id).await?;
        let h = historial(&previos);
        // Hora de Colombia sin fracciones (IssueTime y CUDE).
        let ahora = (self.radian.reloj)().to_offset(fe_domain::OFFSET_COLOMBIA);
        let ahora = ahora.replace_nanosecond(0).unwrap_or(ahora);
        match validar_evento(&h, TipoEvento::AceptacionTacita, ahora, &self.radian.plazos) {
            Ok(()) => {}
            Err(ErrorRadian::PlazoNoCumplido(_)) => {
                let fin = fin_plazo_aceptacion(&h, &self.radian.plazos);
                let espera = fin
                    .map(|f| f - ahora)
                    .and_then(|d| Duration::try_from(d).ok())
                    .unwrap_or(self.reglas.espera_consulta_max)
                    .max(Duration::from_secs(1));
                return Ok(self.reprogramar(t, espera, "plazo-no-cumplido").await);
            }
            Err(e) => {
                tracing::info!(cufe = %doc.cufe, codigo = e.regla(), "aceptación tácita no aplica");
                return self.completar_sin_accion(t).await;
            }
        }
        let recibo = previos
            .iter()
            .find(|e| e.tipo == TipoEvento::ReciboBien && e.estado.vigente())
            .ok_or(Fallo::Dato("sin recibo del bien"))?;
        let emisor = self
            .store
            .emisor_por_id(t.emisor_id)
            .await?
            .ok_or(Fallo::Dato("emisor inexistente"))?;
        let tercero: Tercero = serde_json::from_value(emisor.datos.clone())
            .map_err(|_| Fallo::Dato("datos del emisor"))?;
        let (id_adq, nombre_adq) = self.store.adquirente_descifrado(doc.id, &self.pii).await?;
        let nit_adq = id_adq
            .expose_secret()
            .split_once(':')
            .map(|(_, n)| n.split('-').next().unwrap_or(n).to_owned())
            .ok_or(Fallo::Dato("identificación del adquirente"))?;
        let software = self
            .radian
            .secretos
            .software(&emisor.secretos_ref)
            .await
            .map_err(|_| Fallo::Dato("secretos del software"))?;
        // Número en una sentencia autónoma (el bloqueo del consecutivo no
        // dura la firma ni la subida; un hueco se admite).
        let numero = self.store.reservar_numero_evento(t.emisor_id).await?;
        let datos = DatosEvento {
            tipo: TipoEvento::AceptacionTacita,
            concepto: None,
            numero: numero.clone(),
            emision: FechaHora::nueva(ahora).map_err(|_| Fallo::Dato("fecha"))?,
            emisor: ParteEvento {
                razon_social: tercero.razon_social.clone(),
                identificacion: tercero.identificacion.clone(),
                tipo_organizacion: tercero.tipo_organizacion,
            },
            receptor: ParteEvento::dian(),
            referencia: ReferenciaEvento {
                numero: doc.numero.clone(),
                cufe: fe_domain::Cufe::try_from(doc.cufe.as_str())
                    .map_err(|_| Fallo::Dato("CUFE"))?,
                tipo_documento: doc.tipo_documento.clone(),
            },
            persona: None,
            notas: vec![nota_tacita(
                &recibo.numero,
                &recibo.cude,
                nombre_adq.expose_secret(),
                &nit_adq,
            )],
            ambiente: if emisor.ambiente == 1 {
                fe_crypto::Ambiente::Produccion
            } else {
                fe_crypto::Ambiente::Pruebas
            },
            software_id: software.software_id,
            proveedor: tercero.identificacion.clone(),
        };
        drop((id_adq, nombre_adq));
        let pin = software.pin;
        let firmador = Arc::clone(&self.procesamiento.firmador);
        let (xml, cude) = tokio::task::spawn_blocking(move || -> Result<_, &'static str> {
            let x = generar_evento(&datos, &pin).map_err(|_| "generación de la 034")?;
            let cude = x.cufe().as_str().to_owned();
            let f = x
                .firmar(firmador.as_ref(), &OpcionesFirma::en(ahora))
                .map_err(|_| "firma de la 034")?;
            Ok((f.into_xml(), cude))
        })
        .await
        .map_err(|_| Fallo::Tarea)?
        .map_err(Fallo::Dato)?;
        let id = Uuid::new_v4();
        let llave_xml = format!(
            "{}/eventos/{:04}/{:02}/{id}/evento-034.xml",
            emisor.nit,
            ahora.year(),
            u8::from(ahora.month())
        );
        let sha = sha256(&xml);
        match self
            .almacen
            .guardar(&llave_xml, xml, "application/xml")
            .await
        {
            Ok(()) => {}
            Err(_) => return Err(Fallo::Almacen("escritura".into())),
        }
        let mut tx = self.store.abrir_trabajo(t, &self.id_worker).await?;
        let actuales = tx.historial_documento().await?;
        if let Err(e) = validar_evento(
            &historial(&actuales),
            TipoEvento::AceptacionTacita,
            ahora,
            &self.radian.plazos,
        ) {
            tracing::info!(cufe = %doc.cufe, codigo = e.regla(), "aceptación tácita descartada: el historial cambió");
            tx.completar(&[]).await?;
            return Ok(Resultado::Completado);
        }
        tx.registrar_evento(&NuevoEventoRadian {
            id,
            direccion: Direccion::Emitido,
            documento_id: Some(doc.id),
            recibido_id: None,
            tipo: TipoEvento::AceptacionTacita,
            numero,
            cude: cude.clone(),
            emitido_en: ahora,
            concepto: None,
            llave_xml,
            sha256_xml: sha,
        })
        .await?;
        tx.auditar(
            &EventoAuditoria::nuevo(t.emisor_id, "radian.emitido", Some(id))
                .con("tipo", "034")
                .con("cude", cude.clone())
                .con("cufe", doc.cufe.clone()),
        )
        .await?;
        tx.completar(&[]).await?;
        tracing::info!(cufe = %doc.cufe, nit_emisor = %emisor.nit, cude = %cude, estado = "firmado", "aceptación tácita (034) emitida");
        Ok(Resultado::Completado)
    }
}
