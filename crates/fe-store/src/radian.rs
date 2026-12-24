//! Persistencia RADIAN: documentos recibidos (buzón) y eventos 030-034
//! (migración `20261221000001_radian.sql`).
//!
//! - Orden y plazos: los valida `fe_domain::radian` sobre el historial
//!   vigente leído **dentro** de la transacción que registra el evento,
//!   tras un `pg_advisory_xact_lock` por factura (dos eventos simultáneos
//!   sobre la misma factura se serializan; los roles de la aplicación no
//!   tienen `UPDATE` sobre la fila para un `FOR UPDATE`). El índice único
//!   parcial `(factura, tipo) WHERE estado <> 'rechazado'` impide además
//!   duplicados (LGC01).
//! - `cbc:ID` del evento: [`siguiente_numero_evento`], contador por emisor
//!   con `INSERT … ON CONFLICT DO UPDATE` (bloquea la fila hasta el
//!   `COMMIT`).
//! - Sin datos personales en claro: la razón social del proveedor va
//!   cifrada; la del adquirente de una factura propia se descifra solo en
//!   el worker (nota de la `034`).

use std::time::Duration;

use fe_domain::radian::{EstadoRadian, EventoRegistrado, TipoEvento};
use rust_decimal::Decimal;
use secrecy::SecretString;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Store;
use crate::emision::EmisionEnCurso;
use crate::error::ErrorStore;
use crate::modelo::EventoOutbox;
use crate::outbox::TransaccionOutbox;
use crate::pii::ClavePii;

/// Prefijo del `cbc:ID` de los eventos (AAD05).
pub const PREFIJO_EVENTO: &str = "EV";

/// Quién generó el evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direccion {
    /// Lo generamos y firmamos.
    Emitido,
    /// Lo generó el adquirente de una factura propia.
    Recibido,
}

impl Direccion {
    /// Columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emitido => "emitido",
            Self::Recibido => "recibido",
        }
    }
}

/// Estado de un evento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoEvento {
    /// Firmado, sin transmitir.
    Firmado,
    /// Transmitido (resultado pendiente).
    Enviado,
    /// Resultado incierto: se reconcilia con `GetStatus`.
    Incierto,
    /// Registrado por la DIAN.
    Aceptado,
    /// Rechazado por la DIAN (no cuenta en el historial).
    Rechazado,
    /// Recibido del adquirente.
    Registrado,
}

impl EstadoEvento {
    /// Columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firmado => "firmado",
            Self::Enviado => "enviado",
            Self::Incierto => "incierto",
            Self::Aceptado => "aceptado",
            Self::Rechazado => "rechazado",
            Self::Registrado => "registrado",
        }
    }

    fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        [
            Self::Firmado,
            Self::Enviado,
            Self::Incierto,
            Self::Aceptado,
            Self::Rechazado,
            Self::Registrado,
        ]
        .into_iter()
        .find(|e| e.as_str() == s)
        .ok_or(ErrorStore::DatoInvalido("estado de evento"))
    }

    /// Cuenta para las reglas de orden (todo menos el rechazado).
    #[must_use]
    pub const fn vigente(self) -> bool {
        !matches!(self, Self::Rechazado)
    }

    /// Efectivo ante la DIAN (para el estado RADIAN mostrado).
    #[must_use]
    pub const fn efectivo(self) -> bool {
        matches!(self, Self::Aceptado | Self::Registrado)
    }
}

/// Evento guardado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoRadian {
    /// Identificador.
    pub id: Uuid,
    /// Emisor del sistema dueño del registro.
    pub emisor_id: Uuid,
    /// Dirección.
    pub direccion: Direccion,
    /// Factura propia.
    pub documento_id: Option<Uuid>,
    /// Documento recibido.
    pub recibido_id: Option<Uuid>,
    /// Tipo.
    pub tipo: TipoEvento,
    /// `cbc:ID`.
    pub numero: String,
    /// CUDE.
    pub cude: String,
    /// `IssueDate` + `IssueTime`.
    pub emitido_en: OffsetDateTime,
    /// Concepto del reclamo.
    pub concepto: Option<String>,
    /// Estado.
    pub estado: EstadoEvento,
    /// Último código de la DIAN.
    pub codigo_dian: Option<String>,
    /// Llave del XML firmado.
    pub llave_xml: String,
    /// SHA-256 del XML.
    pub sha256_xml: Vec<u8>,
    /// Llave del `ApplicationResponse` de la DIAN.
    pub llave_ar: Option<String>,
    /// Registro local (transmisión o recepción; `creado_en`).
    pub registrado_en: OffsetDateTime,
    /// Nombre del XML para la DIAN (§6.5.7), si ya se asignó.
    pub archivo_nombre: Option<String>,
}

impl EventoRadian {
    /// Instante que cuenta para los plazos (LGC14, pág. 600: "3 días
    /// hábiles después de la transmisión del evento"): el mayor entre el
    /// `IssueTime` del evento y su registro local. Un `032` con fecha
    /// atrasada no adelanta el plazo de la aceptación tácita.
    #[must_use]
    pub fn instante_plazo(&self) -> OffsetDateTime {
        self.emitido_en.max(self.registrado_en)
    }
}

/// Evento a registrar.
#[derive(Debug, Clone)]
pub struct NuevoEventoRadian {
    /// Identificador.
    pub id: Uuid,
    /// Dirección.
    pub direccion: Direccion,
    /// Factura propia.
    pub documento_id: Option<Uuid>,
    /// Documento recibido.
    pub recibido_id: Option<Uuid>,
    /// Tipo.
    pub tipo: TipoEvento,
    /// `cbc:ID`.
    pub numero: String,
    /// CUDE.
    pub cude: String,
    /// Fecha del evento.
    pub emitido_en: OffsetDateTime,
    /// Concepto (`031`).
    pub concepto: Option<String>,
    /// Llave del XML en el almacén.
    pub llave_xml: String,
    /// SHA-256 del XML.
    pub sha256_xml: [u8; 32],
}

/// Estado de un documento recibido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoRecibido {
    /// Firma y consistencia verificadas; falta la confirmación de la DIAN.
    Recibido,
    /// Confirmado por la DIAN (`GetStatus`).
    Validado,
    /// La DIAN no lo reconoce como válido.
    Invalido,
}

impl EstadoRecibido {
    /// Columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recibido => "recibido",
            Self::Validado => "validado",
            Self::Invalido => "invalido",
        }
    }

    fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        [Self::Recibido, Self::Validado, Self::Invalido]
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or(ErrorStore::DatoInvalido("estado de recibido"))
    }
}

/// Documento recibido guardado. `Debug` sin datos personales (la razón
/// social va cifrada).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentoRecibido {
    /// Identificador.
    pub id: Uuid,
    /// Emisor del sistema (adquirente).
    pub emisor_id: Uuid,
    /// CUFE.
    pub cufe: String,
    /// Número.
    pub numero: String,
    /// Tipo (`01`…).
    pub tipo_documento: String,
    /// Ambiente (`1`/`2`).
    pub ambiente: i16,
    /// NIT (u otro documento) del proveedor, sin DV.
    pub nit_proveedor: String,
    /// Tipo de documento del proveedor (`31` NIT, …).
    pub tipo_doc_proveedor: String,
    /// Tipo de persona del proveedor (`1` jurídica, `2` natural).
    pub tipo_org_proveedor: i16,
    /// Razón social cifrada.
    pub razon_social_cifrada: Vec<u8>,
    /// Versión de la llave de PII.
    pub clave_version: i16,
    /// Emisión.
    pub emitida_en: OffsetDateTime,
    /// Forma de pago.
    pub forma_pago: Option<String>,
    /// Moneda.
    pub moneda: String,
    /// Total.
    pub valor_total: Decimal,
    /// Estado.
    pub estado: EstadoRecibido,
    /// Código de la DIAN.
    pub codigo_dian: Option<String>,
    /// Llave del `AttachedDocument`.
    pub llave_attached: String,
    /// SHA-256 del `AttachedDocument`.
    pub sha256_attached: Vec<u8>,
    /// Llave de la factura.
    pub llave_xml: String,
    /// SHA-256 de la factura.
    pub sha256_xml: Vec<u8>,
    /// Recepción.
    pub recibido_en: OffsetDateTime,
}

/// Documento recibido a registrar.
#[derive(Debug, Clone)]
pub struct NuevoDocumentoRecibido {
    /// Identificador.
    pub id: Uuid,
    /// CUFE.
    pub cufe: String,
    /// Número.
    pub numero: String,
    /// Tipo.
    pub tipo_documento: String,
    /// Ambiente.
    pub ambiente: i16,
    /// NIT (u otro documento) del proveedor, sin DV.
    pub nit_proveedor: String,
    /// Tipo de documento del proveedor.
    pub tipo_doc_proveedor: String,
    /// Tipo de persona del proveedor.
    pub tipo_org_proveedor: i16,
    /// Razón social cifrada ([`cifrar_razon_social`]).
    pub razon_social_cifrada: Vec<u8>,
    /// Versión de la llave.
    pub clave_version: i16,
    /// Emisión.
    pub emitida_en: OffsetDateTime,
    /// Forma de pago.
    pub forma_pago: Option<String>,
    /// Moneda.
    pub moneda: String,
    /// Total.
    pub valor_total: Decimal,
    /// Llave del `AttachedDocument`.
    pub llave_attached: String,
    /// SHA-256 del `AttachedDocument`.
    pub sha256_attached: [u8; 32],
    /// Llave de la factura.
    pub llave_xml: String,
    /// SHA-256 de la factura.
    pub sha256_xml: [u8; 32],
}

fn huella_proveedor(pii: &ClavePii, emisor_id: Uuid, nit: &str) -> [u8; 32] {
    pii.huella(emisor_id, "proveedor", nit)
}

/// Cifra la razón social de un proveedor (ligada a emisor y NIT).
///
/// # Errors
/// [`ErrorStore::Pii`].
pub fn cifrar_razon_social(
    pii: &ClavePii,
    emisor_id: Uuid,
    nit: &str,
    razon_social: &str,
) -> Result<Vec<u8>, ErrorStore> {
    pii.cifrar(
        emisor_id,
        &huella_proveedor(pii, emisor_id, nit),
        "razon_social_proveedor",
        razon_social,
    )
}

/// Descifra la razón social de un proveedor.
///
/// # Errors
/// [`ErrorStore::Pii`].
pub fn razon_social_proveedor(
    pii: &ClavePii,
    d: &DocumentoRecibido,
) -> Result<SecretString, ErrorStore> {
    if d.clave_version != pii.version() {
        return Err(ErrorStore::Pii("versión de la llave de PII distinta"));
    }
    pii.descifrar(
        d.emisor_id,
        &huella_proveedor(pii, d.emisor_id, &d.nit_proveedor),
        "razon_social_proveedor",
        &d.razon_social_cifrada,
    )
}

/// Historial vigente (para `fe_domain::radian::validar_evento`).
#[must_use]
pub fn historial(eventos: &[EventoRadian]) -> Vec<EventoRegistrado> {
    eventos
        .iter()
        .filter(|e| e.estado.vigente())
        .map(|e| EventoRegistrado {
            tipo: e.tipo,
            instante: e.instante_plazo(),
        })
        .collect()
}

/// Estado RADIAN con los eventos efectivos (aceptados o registrados).
#[must_use]
pub fn estado_radian(eventos: &[EventoRadian]) -> EstadoRadian {
    let h: Vec<_> = eventos
        .iter()
        .filter(|e| e.estado.efectivo())
        .map(|e| EventoRegistrado {
            tipo: e.tipo,
            instante: e.instante_plazo(),
        })
        .collect();
    EstadoRadian::de(&h)
}

const COLUMNAS_EVENTO: &str = "id, emisor_id, direccion, documento_id, recibido_id, tipo, numero, cude, emitido_en, concepto, estado, codigo_dian, llave_xml, sha256_xml, llave_ar, creado_en, archivo_nombre";

fn evento_desde(f: &PgRow) -> Result<EventoRadian, ErrorStore> {
    let tipo: String = f.try_get("tipo")?;
    let direccion: String = f.try_get("direccion")?;
    Ok(EventoRadian {
        id: f.try_get("id")?,
        emisor_id: f.try_get("emisor_id")?,
        direccion: if direccion == "emitido" {
            Direccion::Emitido
        } else {
            Direccion::Recibido
        },
        documento_id: f.try_get("documento_id")?,
        recibido_id: f.try_get("recibido_id")?,
        tipo: TipoEvento::desde_codigo(&tipo).ok_or(ErrorStore::DatoInvalido("tipo de evento"))?,
        numero: f.try_get("numero")?,
        cude: f.try_get("cude")?,
        emitido_en: f.try_get("emitido_en")?,
        concepto: f.try_get("concepto")?,
        estado: EstadoEvento::desde_bd(f.try_get("estado")?)?,
        codigo_dian: f.try_get("codigo_dian")?,
        llave_xml: f.try_get("llave_xml")?,
        sha256_xml: f.try_get("sha256_xml")?,
        llave_ar: f.try_get("llave_ar")?,
        registrado_en: f.try_get("creado_en")?,
        archivo_nombre: f.try_get("archivo_nombre")?,
    })
}

const COLUMNAS_RECIBIDO: &str = "id, emisor_id, cufe, numero, tipo_documento, ambiente, nit_proveedor, tipo_doc_proveedor, tipo_org_proveedor, razon_social_cifrada, clave_version, emitida_en, forma_pago, moneda, valor_total, estado, codigo_dian, llave_attached, sha256_attached, llave_xml, sha256_xml, recibido_en";

fn recibido_desde(f: &PgRow) -> Result<DocumentoRecibido, ErrorStore> {
    Ok(DocumentoRecibido {
        id: f.try_get("id")?,
        emisor_id: f.try_get("emisor_id")?,
        cufe: f.try_get("cufe")?,
        numero: f.try_get("numero")?,
        tipo_documento: f.try_get("tipo_documento")?,
        ambiente: f.try_get("ambiente")?,
        nit_proveedor: f.try_get("nit_proveedor")?,
        tipo_doc_proveedor: f.try_get("tipo_doc_proveedor")?,
        tipo_org_proveedor: f.try_get("tipo_org_proveedor")?,
        razon_social_cifrada: f.try_get("razon_social_cifrada")?,
        clave_version: f.try_get("clave_version")?,
        emitida_en: f.try_get("emitida_en")?,
        forma_pago: f.try_get("forma_pago")?,
        moneda: f.try_get("moneda")?,
        valor_total: f.try_get("valor_total")?,
        estado: EstadoRecibido::desde_bd(f.try_get("estado")?)?,
        codigo_dian: f.try_get("codigo_dian")?,
        llave_attached: f.try_get("llave_attached")?,
        sha256_attached: f.try_get("sha256_attached")?,
        llave_xml: f.try_get("llave_xml")?,
        sha256_xml: f.try_get("sha256_xml")?,
        recibido_en: f.try_get("recibido_en")?,
    })
}

async fn eventos_donde(
    c: &mut PgConnection,
    columna: &'static str,
    id: Uuid,
) -> Result<Vec<EventoRadian>, ErrorStore> {
    let sql = format!(
        "SELECT {COLUMNAS_EVENTO} FROM eventos_radian WHERE {columna} = $1 ORDER BY emitido_en, creado_en"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_all(c)
        .await?
        .iter()
        .map(evento_desde)
        .collect()
}

/// Bloqueo transaccional por factura (serializa los eventos de una misma
/// factura).
async fn bloquear_factura(c: &mut PgConnection, id: Uuid) -> Result<(), ErrorStore> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 6))")
        .bind(id)
        .execute(c)
        .await?;
    Ok(())
}

/// Siguiente `cbc:ID` de evento del emisor (`EV1`, `EV2`, …).
///
/// # Errors
/// [`ErrorStore::Bd`].
async fn siguiente_numero_evento(
    c: &mut PgConnection,
    emisor_id: Uuid,
) -> Result<String, ErrorStore> {
    let n: i64 = sqlx::query_scalar(
        "INSERT INTO consecutivos_evento (emisor_id, ultimo) VALUES ($1, 1)
         ON CONFLICT (emisor_id) DO UPDATE SET ultimo = consecutivos_evento.ultimo + 1
         RETURNING ultimo",
    )
    .bind(emisor_id)
    .fetch_one(c)
    .await?;
    Ok(format!("{PREFIJO_EVENTO}{n}"))
}

async fn insertar_evento(
    c: &mut PgConnection,
    emisor_id: Uuid,
    e: &NuevoEventoRadian,
) -> Result<(), ErrorStore> {
    let estado = match e.direccion {
        Direccion::Emitido => EstadoEvento::Firmado,
        Direccion::Recibido => EstadoEvento::Registrado,
    };
    sqlx::query(
        "INSERT INTO eventos_radian (id, emisor_id, direccion, documento_id, recibido_id, tipo,
                                     numero, cude, emitido_en, concepto, estado, llave_xml,
                                     sha256_xml)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(e.id)
    .bind(emisor_id)
    .bind(e.direccion.as_str())
    .bind(e.documento_id)
    .bind(e.recibido_id)
    .bind(e.tipo.codigo())
    .bind(&e.numero)
    .bind(&e.cude)
    .bind(e.emitido_en)
    .bind(e.concepto.as_deref())
    .bind(estado.as_str())
    .bind(&e.llave_xml)
    .bind(e.sha256_xml.as_slice())
    .execute(c)
    .await?;
    Ok(())
}

/// Objetivo de un evento del outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Objetivo {
    /// Documento propio.
    Documento(Uuid),
    /// Evento RADIAN.
    EventoRadian(Uuid),
    /// Documento recibido.
    Recibido(Uuid),
}

async fn encolar_en(
    c: &mut PgConnection,
    objetivo: Objetivo,
    evento: EventoOutbox,
    retraso: Duration,
) -> Result<i64, ErrorStore> {
    let (d, e, r) = match objetivo {
        Objetivo::Documento(x) => (Some(x), None, None),
        Objetivo::EventoRadian(x) => (None, Some(x), None),
        Objetivo::Recibido(x) => (None, None, Some(x)),
    };
    Ok(sqlx::query_scalar(
        "INSERT INTO outbox (documento_id, evento_radian_id, recibido_id, evento, disponible_en)
         VALUES ($1, $2, $3, $4, now() + $5 * interval '1 millisecond') RETURNING id",
    )
    .bind(d)
    .bind(e)
    .bind(r)
    .bind(evento.as_str())
    .bind(i64::try_from(retraso.as_millis()).unwrap_or(i64::MAX))
    .fetch_one(c)
    .await?)
}

impl Store {
    /// Documento recibido del emisor.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn documento_recibido(
        &self,
        emisor_id: Uuid,
        id: Uuid,
    ) -> Result<Option<DocumentoRecibido>, ErrorStore> {
        let sql = format!(
            "SELECT {COLUMNAS_RECIBIDO} FROM documentos_recibidos WHERE id = $1 AND emisor_id IS NOT DISTINCT FROM $2"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(emisor_id)
            .fetch_optional(self.pool())
            .await?
            .as_ref()
            .map(recibido_desde)
            .transpose()
    }

    /// Documento recibido por CUFE.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn documento_recibido_por_cufe(
        &self,
        emisor_id: Uuid,
        cufe: &str,
    ) -> Result<Option<DocumentoRecibido>, ErrorStore> {
        let sql = format!(
            "SELECT {COLUMNAS_RECIBIDO} FROM documentos_recibidos WHERE emisor_id = $1 AND cufe = $2"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(emisor_id)
            .bind(cufe)
            .fetch_optional(self.pool())
            .await?
            .as_ref()
            .map(recibido_desde)
            .transpose()
    }

    /// Eventos de un documento recibido.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn eventos_de_recibido(&self, id: Uuid) -> Result<Vec<EventoRadian>, ErrorStore> {
        let mut c = self.pool().acquire().await?;
        eventos_donde(&mut c, "recibido_id", id).await
    }

    /// Eventos de una factura propia.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn eventos_de_documento(&self, id: Uuid) -> Result<Vec<EventoRadian>, ErrorStore> {
        let mut c = self.pool().acquire().await?;
        eventos_donde(&mut c, "documento_id", id).await
    }

    /// Un evento del emisor.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn evento_radian(
        &self,
        emisor_id: Uuid,
        id: Uuid,
    ) -> Result<Option<EventoRadian>, ErrorStore> {
        let sql = format!(
            "SELECT {COLUMNAS_EVENTO} FROM eventos_radian WHERE id = $1 AND emisor_id IS NOT DISTINCT FROM $2"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(emisor_id)
            .fetch_optional(self.pool())
            .await?
            .as_ref()
            .map(evento_desde)
            .transpose()
    }

    /// HMAC de la identificación del adquirente de una factura propia
    /// (para comparar con el emisor de un evento recibido sin descifrar).
    ///
    /// # Errors
    /// [`ErrorStore::NoEncontrado`]; [`ErrorStore::Bd`].
    pub async fn huella_adquirente(&self, documento_id: Uuid) -> Result<Vec<u8>, ErrorStore> {
        sqlx::query_scalar(
            "SELECT a.identificacion_hmac FROM documentos d JOIN adquirentes a ON a.id = d.adquirente_id
              WHERE d.id = $1",
        )
        .bind(documento_id)
        .fetch_optional(self.pool())
        .await?
        .ok_or(ErrorStore::NoEncontrado)
    }

    /// Identificación (`tipo:numero[-dv]`) y razón social del adquirente de
    /// una factura propia, descifradas (solo el rol `fe_worker`: nota y
    /// `ReceiverParty` de la `034`).
    ///
    /// # Errors
    /// [`ErrorStore::Pii`]; [`ErrorStore::NoEncontrado`]; [`ErrorStore::Bd`].
    pub async fn adquirente_descifrado(
        &self,
        documento_id: Uuid,
        pii: &ClavePii,
    ) -> Result<(SecretString, SecretString), ErrorStore> {
        let f = sqlx::query(
            "SELECT a.emisor_id, a.identificacion_hmac, a.identificacion_cifrada,
                    a.razon_social_cifrada, a.clave_version
               FROM documentos d JOIN adquirentes a ON a.id = d.adquirente_id
              WHERE d.id = $1",
        )
        .bind(documento_id)
        .fetch_optional(self.pool())
        .await?
        .ok_or(ErrorStore::NoEncontrado)?;
        if f.try_get::<i16, _>("clave_version")? != pii.version() {
            return Err(ErrorStore::Pii("versión de la llave de PII distinta"));
        }
        let huella: [u8; 32] = f
            .try_get::<Vec<u8>, _>("identificacion_hmac")?
            .try_into()
            .map_err(|_| ErrorStore::DatoInvalido("huella"))?;
        let emisor: Uuid = f.try_get("emisor_id")?;
        let id = pii.descifrar(
            emisor,
            &huella,
            "identificacion",
            &f.try_get::<Vec<u8>, _>("identificacion_cifrada")?,
        )?;
        let nombre = pii.descifrar(
            emisor,
            &huella,
            "razon_social",
            &f.try_get::<Vec<u8>, _>("razon_social_cifrada")?,
        )?;
        Ok((id, nombre))
    }

    /// Facturas propias candidatas a la aceptación tácita: aceptadas por la
    /// DIAN, con un `032` recibido, sin `031`/`033` vigentes, sin **ninguna**
    /// `034` (una `034` rechazada por la DIAN no se reintenta sola: la
    /// revisa el operador; si no, el barrido la reemitiría sin fin) y sin
    /// una `aceptacion_tacita` pendiente. Un emisor en contingencia espera al
    /// restablecimiento (anexo §12.1, pág. 679). Devuelve (documento, emisor, inicio
    /// del plazo: el mayor entre el `IssueTime` del `032` y su registro,
    /// ver [`EventoRadian::instante_plazo`]); el plazo lo filtra quien
    /// llama (calendario de días hábiles).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn candidatos_tacita(
        &self,
        limite: i64,
    ) -> Result<Vec<(Uuid, Uuid, OffsetDateTime)>, ErrorStore> {
        let filas = sqlx::query(
            "SELECT d.id, d.emisor_id, greatest(r.emitido_en, r.creado_en) AS inicio
               FROM eventos_radian r JOIN documentos d ON d.id = r.documento_id
              WHERE r.tipo = '032' AND r.estado <> 'rechazado' AND d.estado = 'aceptado'
                AND NOT EXISTS (SELECT 1 FROM periodos_contingencia p
                                 WHERE p.emisor_id = d.emisor_id AND p.restablecido_en IS NULL)
                AND NOT EXISTS (SELECT 1 FROM eventos_radian x
                                 WHERE x.documento_id = d.id
                                   AND (x.tipo = '034'
                                        OR (x.tipo IN ('031', '033') AND x.estado <> 'rechazado')))
                AND NOT EXISTS (SELECT 1 FROM outbox o
                                 WHERE o.documento_id = d.id AND o.evento = 'aceptacion_tacita'
                                   AND (o.completado_en IS NULL OR o.fallido_en IS NOT NULL))
              ORDER BY inicio LIMIT $1",
        )
        .bind(limite.clamp(1, 10_000))
        .fetch_all(self.pool())
        .await?;
        filas
            .iter()
            .map(|f| {
                Ok((
                    f.try_get("id")?,
                    f.try_get("emisor_id")?,
                    f.try_get("inicio")?,
                ))
            })
            .collect()
    }

    /// Reserva el siguiente `cbc:ID` de evento del emisor (`EV1`, `EV2`, …)
    /// en una sentencia **autónoma** (fuera de cualquier transacción de
    /// emisión): el bloqueo de la fila de `consecutivos_evento` dura solo
    /// esa sentencia y no la firma ni la subida al almacén. El número va
    /// dentro del XML firmado y del CUDE, así que no se puede tomar
    /// después de firmar; si la emisión falla queda un hueco, que se
    /// admite: los eventos no tienen rango autorizado (AAD05 solo exige
    /// que no se repita).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn reservar_numero_evento(&self, emisor_id: Uuid) -> Result<String, ErrorStore> {
        let mut c = self.pool().acquire().await?;
        siguiente_numero_evento(&mut c, emisor_id).await
    }

    /// Nombre del XML de un evento emitido (§6.5.7): si ya tiene uno lo
    /// devuelve; si no, toma el siguiente consecutivo `ar` del emisor para
    /// `anio` (`consecutivos_archivo`, el mismo contador de los
    /// `ApplicationResponse`) y guarda el nombre que arma `armar`. En una
    /// transacción con el evento bloqueado: dos workers no asignan dos
    /// nombres.
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`]; [`ErrorStore::NoEncontrado`];
    /// [`ErrorStore::Bd`].
    pub async fn nombre_archivo_evento(
        &self,
        evento_id: Uuid,
        anio: i32,
        armar: impl FnOnce(u32) -> Option<String> + Send,
    ) -> Result<String, ErrorStore> {
        let anio = i16::try_from(anio).map_err(|_| ErrorStore::DatoInvalido("año"))?;
        let mut tx = self.pool().begin().await?;
        let f = sqlx::query(
            "SELECT emisor_id, archivo_nombre FROM eventos_radian
              WHERE id = $1 AND direccion = 'emitido' FOR UPDATE",
        )
        .bind(evento_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ErrorStore::NoEncontrado)?;
        if let Some(n) = f.try_get::<Option<String>, _>("archivo_nombre")? {
            return Ok(n);
        }
        let emisor: Uuid = f.try_get("emisor_id")?;
        let c: i64 = sqlx::query_scalar(
            "INSERT INTO consecutivos_archivo (emisor_id, tipo, anio, ultimo) VALUES ($1, 'ar', $2, 1)
             ON CONFLICT (emisor_id, tipo, anio)
             DO UPDATE SET ultimo = consecutivos_archivo.ultimo + 1
             RETURNING ultimo",
        )
        .bind(emisor)
        .bind(anio)
        .fetch_one(&mut *tx)
        .await?;
        let consecutivo = u32::try_from(c).map_err(|_| ErrorStore::DatoInvalido("consecutivo"))?;
        let nombre = armar(consecutivo).ok_or(ErrorStore::DatoInvalido("nombre de archivo"))?;
        sqlx::query(
            "UPDATE eventos_radian SET archivo_anio = $2, archivo_consecutivo = $3, archivo_nombre = $4
              WHERE id = $1",
        )
        .bind(evento_id)
        .bind(anio)
        .bind(c)
        .bind(&nombre)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(nombre)
    }

    /// Encola la `aceptacion_tacita` de una factura (idempotente: si ya hay
    /// una pendiente no hace nada). `true` si la encoló.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn encolar_tacita(&self, documento_id: Uuid) -> Result<bool, ErrorStore> {
        let mut c = self.pool().acquire().await?;
        match encolar_en(
            &mut c,
            Objetivo::Documento(documento_id),
            EventoOutbox::AceptacionTacita,
            Duration::ZERO,
        )
        .await
        {
            Ok(_) => Ok(true),
            Err(ErrorStore::Duplicado(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl EmisionEnCurso {
    /// Registra un documento recibido (y su validación con la DIAN en el
    /// outbox).
    ///
    /// # Errors
    /// [`ErrorStore::Duplicado`] si el CUFE ya estaba; [`ErrorStore::Bd`].
    pub async fn registrar_recibido(
        &mut self,
        d: &NuevoDocumentoRecibido,
    ) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO documentos_recibidos (id, emisor_id, cufe, numero, tipo_documento,
                 ambiente, nit_proveedor, razon_social_cifrada, clave_version, emitida_en,
                 forma_pago, moneda, valor_total, llave_attached, sha256_attached, llave_xml,
                 sha256_xml, tipo_doc_proveedor, tipo_org_proveedor)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                     $18, $19)",
        )
        .bind(d.id)
        .bind(self.emisor_id)
        .bind(&d.cufe)
        .bind(&d.numero)
        .bind(&d.tipo_documento)
        .bind(d.ambiente)
        .bind(&d.nit_proveedor)
        .bind(&d.razon_social_cifrada)
        .bind(d.clave_version)
        .bind(d.emitida_en)
        .bind(d.forma_pago.as_deref())
        .bind(&d.moneda)
        .bind(d.valor_total)
        .bind(&d.llave_attached)
        .bind(d.sha256_attached.as_slice())
        .bind(&d.llave_xml)
        .bind(d.sha256_xml.as_slice())
        .bind(&d.tipo_doc_proveedor)
        .bind(d.tipo_org_proveedor)
        .execute(&mut *self.tx)
        .await?;
        encolar_en(
            &mut self.tx,
            Objetivo::Recibido(d.id),
            EventoOutbox::ValidarRecibido,
            Duration::ZERO,
        )
        .await?;
        Ok(())
    }

    /// Bloquea la factura (propia o recibida) y devuelve su historial
    /// vigente **dentro** de la transacción.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn historial_bloqueado(
        &mut self,
        objetivo: Objetivo,
    ) -> Result<Vec<EventoRadian>, ErrorStore> {
        let (col, id) = match objetivo {
            Objetivo::Documento(x) => ("documento_id", x),
            Objetivo::Recibido(x) => ("recibido_id", x),
            Objetivo::EventoRadian(_) => return Err(ErrorStore::DatoInvalido("objetivo")),
        };
        bloquear_factura(&mut self.tx, id).await?;
        eventos_donde(&mut self.tx, col, id).await
    }

    /// Registra un evento; si es emitido, encola su transmisión.
    ///
    /// # Errors
    /// [`ErrorStore::Duplicado`] (LGC01); [`ErrorStore::Bd`].
    pub async fn registrar_evento(&mut self, e: &NuevoEventoRadian) -> Result<(), ErrorStore> {
        insertar_evento(&mut self.tx, self.emisor_id, e).await?;
        if e.direccion == Direccion::Emitido {
            encolar_en(
                &mut self.tx,
                Objetivo::EventoRadian(e.id),
                EventoOutbox::EnviarEvento,
                Duration::ZERO,
            )
            .await?;
        }
        Ok(())
    }
}

impl TransaccionOutbox {
    /// Bloquea la factura propia del evento y devuelve su historial.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn historial_documento(&mut self) -> Result<Vec<EventoRadian>, ErrorStore> {
        let id = self.trabajo().documento()?;
        bloquear_factura(self.conexion(), id).await?;
        eventos_donde(self.conexion(), "documento_id", id).await
    }

    /// Registra la `034` emitida y encola su transmisión.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_evento(&mut self, e: &NuevoEventoRadian) -> Result<(), ErrorStore> {
        let emisor = self.trabajo().emisor_id;
        insertar_evento(self.conexion(), emisor, e).await?;
        encolar_en(
            self.conexion(),
            Objetivo::EventoRadian(e.id),
            EventoOutbox::EnviarEvento,
            Duration::ZERO,
        )
        .await?;
        Ok(())
    }

    /// Cambia el estado del evento RADIAN del trabajo (máquina de estados
    /// en el trigger) y lo audita.
    ///
    /// # Errors
    /// [`ErrorStore::TransicionInvalida`] no aplica: el trigger rechaza la
    /// transición con [`ErrorStore::Bd`]; [`ErrorStore::DatoInvalido`] si
    /// el estado no era `de`.
    pub async fn transicionar_evento(
        &mut self,
        de: EstadoEvento,
        a: EstadoEvento,
        codigo_dian: Option<&str>,
    ) -> Result<(), ErrorStore> {
        let id = self
            .trabajo()
            .evento_radian_id
            .ok_or(ErrorStore::DatoInvalido("el trabajo no es de un evento"))?;
        let emisor = self.trabajo().emisor_id;
        let n = sqlx::query(
            "UPDATE eventos_radian SET estado = $3, codigo_dian = coalesce($4, codigo_dian)
              WHERE id = $1 AND estado = $2",
        )
        .bind(id)
        .bind(de.as_str())
        .bind(a.as_str())
        .bind(codigo_dian)
        .execute(self.conexion())
        .await?
        .rows_affected();
        if n != 1 {
            return Err(ErrorStore::DatoInvalido("estado del evento cambió"));
        }
        let mut ev = crate::auditoria::EventoAuditoria::nuevo(emisor, "radian.estado", Some(id))
            .con("de", de.as_str())
            .con("a", a.as_str());
        if let Some(c) = codigo_dian {
            ev = ev.con("codigo_dian", c);
        }
        self.auditar(&ev).await
    }

    /// Registra el `ApplicationResponse` de la DIAN del evento (subido
    /// antes al almacén). Si ya tenía uno, se conserva el primero.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_ar_evento(
        &mut self,
        llave: &str,
        sha256: &[u8; 32],
    ) -> Result<(), ErrorStore> {
        let id = self
            .trabajo()
            .evento_radian_id
            .ok_or(ErrorStore::DatoInvalido("el trabajo no es de un evento"))?;
        sqlx::query(
            "UPDATE eventos_radian SET llave_ar = $2, sha256_ar = $3
              WHERE id = $1 AND llave_ar IS NULL",
        )
        .bind(id)
        .bind(llave)
        .bind(sha256.as_slice())
        .execute(self.conexion())
        .await?;
        Ok(())
    }

    /// Resuelve un documento recibido (`validado` o `invalido`) y lo audita.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn resolver_recibido(
        &mut self,
        estado: EstadoRecibido,
        codigo_dian: Option<&str>,
    ) -> Result<(), ErrorStore> {
        let id = self
            .trabajo()
            .recibido_id
            .ok_or(ErrorStore::DatoInvalido("el trabajo no es de un recibido"))?;
        let emisor = self.trabajo().emisor_id;
        sqlx::query(
            "UPDATE documentos_recibidos SET estado = $2, codigo_dian = coalesce($3, codigo_dian)
              WHERE id = $1 AND estado = 'recibido'",
        )
        .bind(id)
        .bind(estado.as_str())
        .bind(codigo_dian)
        .execute(self.conexion())
        .await?;
        let mut ev =
            crate::auditoria::EventoAuditoria::nuevo(emisor, "recepcion.validacion", Some(id))
                .con("estado", estado.as_str());
        if let Some(c) = codigo_dian {
            ev = ev.con("codigo_dian", c);
        }
        self.auditar(&ev).await
    }
}
