//! Modo contingencia tipo 03 (Fase 6B). Migración
//! `20261223000001_contingencia`.
//!
//! # Qué es (y qué no es)
//!
//! La contingencia tipo 03 cubre los **inconvenientes tecnológicos del
//! facturador** (Res. DIAN 000227 de 2025, art. 1.5.1.5.7.1 num. 1.1; anexo
//! técnico 1.9 §12.1, pág. 679): mientras dure, se expide factura de
//! talonario o de papel (que puede generarse con sistemas informáticos, num.
//! 1.1.1) con la **numeración de contingencia** (rango propio, sin clave
//! técnica: §11.4.1 notas 1 y 2, pág. 662-663), y al superarlo cada una se
//! transcribe como "factura tipo 3" con CUDE y se transmite dentro de las
//! **48 horas** siguientes (num. 1.1.2) por `SendBillSync`.
//!
//! **No** es el procedimiento ante fallas de la DIAN: en ese caso (num. 1.3)
//! se sigue facturando electrónicamente y se expide sin validación previa
//! (el anexo §12.2-12.4, pág. 680-682, lo llama tipo 04 y conserva la
//! numeración normal); lo restablecido se transmite dentro de las 48 horas
//! contadas desde el día siguiente al restablecimiento. Aquí eso lo cubren
//! el outbox, los reintentos y el circuit breaker del worker: el documento
//! queda firmado y en cola hasta que la DIAN responde.
//!
//! # Modelo
//!
//! - [`PeriodoContingencia`]: a lo sumo uno abierto por emisor (índice
//!   único). Se abre a mano (endpoint auditado), por configuración o, si se
//!   habilita, automáticamente cuando el circuit breaker lleva abierto más
//!   de N minutos; se cierra solo a mano ([`EmisionEnCurso::restablecer_contingencia`]).
//! - En un periodo abierto, las facturas se emiten como tipo 03 con el
//!   rango de contingencia ([`EmisionEnCurso::asignar_numero_en`]) y
//!   quedan en `documentos_contingencia` con su `enviar_dian` **retenido**
//!   (`disponible_en = 'infinity'`). Las notas no se emiten.
//! - Una 03 rechazada se corrige con otra transcripción del mismo periodo,
//!   ya restablecido o no, sin retención
//!   ([`EmisionEnCurso::registrar_transcripcion`]).
//! - Al restablecer, [`Store::liberar_contingencia`] (barrido del worker)
//!   libera los retenidos con `disponible_en` = instante del
//!   restablecimiento: el outbox los toma antes que lo nuevo y en orden de
//!   emisión (mismo `disponible_en`, luego `id`, que sigue el consecutivo
//!   porque se inserta con el rango bloqueado).
//! - [`Store::resumen_contingencia`]: retenidos, en plazo, por vencer y
//!   vencidos (para métricas y alarmas).

use std::time::Duration;

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Store;
use crate::auditoria::{self, EventoAuditoria};
use crate::emision::EmisionEnCurso;
use crate::error::ErrorStore;
use crate::modelo::{ClaseDocumento, EstadoDocumento, EventoOutbox};

/// Plazo legal por defecto para transmitir tras superar el inconveniente
/// (Res. 000227, art. 1.5.1.5.7.1 num. 1.1.2).
pub const PLAZO_HORAS: i16 = 48;

/// Condición SQL: el emisor `$emisor` tiene un rango de contingencia activo,
/// vigente hoy (hora de Colombia) y con números libres. Sin él, abrir un
/// periodo dejaría al emisor sin poder facturar.
macro_rules! con_rango {
    ($emisor:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM rangos_numeracion r
                      WHERE r.emisor_id = ",
            $emisor,
            " AND r.clase = 'factura' AND r.activo
                        AND r.contingencia AND r.siguiente <= r.hasta
                        AND (now() AT TIME ZONE interval '-05:00')::date
                            BETWEEN r.vigencia_desde AND r.vigencia_hasta)"
        )
    };
}

/// Transcripción (factura tipo 03) que se quiere reemplazar y la factura de
/// talonario de la que salió.
#[derive(Debug, Clone)]
pub struct TranscripcionPrevia {
    /// Periodo de contingencia (el mismo para la nueva).
    pub periodo_id: Uuid,
    /// `InvoiceTypeCode`.
    pub tipo_documento: String,
    /// Estado de la transcripción.
    pub estado: EstadoDocumento,
    /// Moneda de la factura.
    pub moneda: String,
    /// Total a pagar de la factura.
    pub valor_total: rust_decimal::Decimal,
    /// HMAC de la identificación del adquirente.
    pub adquirente_huella: Vec<u8>,
    /// Documento con el que se expidió la factura de talonario.
    pub talonario_id: Uuid,
    /// Su número.
    pub talonario_numero: String,
    /// Su CUDE.
    pub talonario_cude: String,
    /// Cuándo se expidió.
    pub talonario_emitido_en: OffsetDateTime,
    /// Transcripción que ya la reemplazó.
    pub reemplazada_por: Option<Uuid>,
}

/// Quién abrió el periodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrigenContingencia {
    /// Endpoint administrativo (`POST /v1/contingencia`).
    Manual,
    /// `FE_CONTINGENCIA_NITS` en `fe-api`.
    Configuracion,
    /// Circuit breaker de la DIAN abierto más de N minutos (`fe-worker`).
    Automatico,
}

impl OrigenContingencia {
    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Configuracion => "configuracion",
            Self::Automatico => "automatico",
        }
    }

    fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        match s {
            "manual" => Ok(Self::Manual),
            "configuracion" => Ok(Self::Configuracion),
            "automatico" => Ok(Self::Automatico),
            _ => Err(ErrorStore::DatoInvalido("origen de contingencia")),
        }
    }
}

/// `true` si `s` sirve como código de motivo (`^[a-z0-9][a-z0-9_.-]{0,63}$`).
#[must_use]
pub fn motivo_valido(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.' | b'-')
        })
}

/// `true` si `s` sirve como identificador de operador/cliente.
#[must_use]
pub fn operador_valido(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

/// Periodo de contingencia de un emisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeriodoContingencia {
    /// Identificador.
    pub id: Uuid,
    /// Emisor.
    pub emisor_id: Uuid,
    /// Origen.
    pub origen: OrigenContingencia,
    /// Código del motivo.
    pub motivo: String,
    /// Quién lo abrió (cliente de la API, `configuracion`, `fe-worker`).
    pub iniciado_por: String,
    /// Inicio.
    pub iniciado_en: OffsetDateTime,
    /// Quién lo restableció.
    pub restablecido_por: Option<String>,
    /// Momento en que se superó el inconveniente.
    pub restablecido_en: Option<OffsetDateTime>,
    /// Plazo legal en horas desde el restablecimiento.
    pub plazo_horas: i16,
}

impl PeriodoContingencia {
    /// `true` mientras no se restablezca.
    #[must_use]
    pub fn abierto(&self) -> bool {
        self.restablecido_en.is_none()
    }

    /// Límite para transmitir (restablecimiento + plazo); `None` si sigue
    /// abierto (el plazo aún no corre).
    #[must_use]
    pub fn plazo_hasta(&self) -> Option<OffsetDateTime> {
        self.restablecido_en
            .map(|r| r + time::Duration::hours(i64::from(self.plazo_horas)))
    }
}

const COLUMNAS: &str = "id, emisor_id, origen, motivo, iniciado_por, iniciado_en, \
                        restablecido_por, restablecido_en, plazo_horas";

fn periodo_desde(f: &PgRow) -> Result<PeriodoContingencia, ErrorStore> {
    Ok(PeriodoContingencia {
        id: f.try_get("id")?,
        emisor_id: f.try_get("emisor_id")?,
        origen: OrigenContingencia::desde_bd(f.try_get("origen")?)?,
        motivo: f.try_get("motivo")?,
        iniciado_por: f.try_get("iniciado_por")?,
        iniciado_en: f.try_get("iniciado_en")?,
        restablecido_por: f.try_get("restablecido_por")?,
        restablecido_en: f.try_get("restablecido_en")?,
        plazo_horas: f.try_get("plazo_horas")?,
    })
}

/// Documentos de contingencia que la DIAN aún no valida. Una 03 rechazada y
/// sin volver a transcribir sigue contando en el plazo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResumenContingencia {
    /// Periodos abiertos.
    pub periodos_abiertos: i64,
    /// En un periodo abierto: retenidos hasta el restablecimiento.
    pub retenidos: i64,
    /// Restablecidos y dentro del plazo (incluye los por vencer).
    pub en_plazo: i64,
    /// Restablecidos con menos de `aviso` para el límite.
    pub por_vencer: i64,
    /// Restablecidos con el plazo vencido sin resolver: **alarma**.
    pub vencidos: i64,
    /// Rechazados por la DIAN: la transcripción no quedó validada. **Alarma**
    /// (hay que corregirla y volver a transcribirla). No cuenta la que ya
    /// tiene otra transcripción.
    pub rechazados: i64,
    /// Rechazos de la DIAN desde siempre, corregidos o no: nunca baja.
    pub rechazos: i64,
    /// Límite más próximo entre los pendientes restablecidos.
    pub proximo_limite: Option<OffsetDateTime>,
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl Store {
    /// Periodo abierto del emisor, si hay.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn periodo_abierto(
        &self,
        emisor_id: Uuid,
    ) -> Result<Option<PeriodoContingencia>, ErrorStore> {
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNAS} FROM periodos_contingencia
              WHERE emisor_id = $1 AND restablecido_en IS NULL"
        )))
        .bind(emisor_id)
        .fetch_optional(self.pool())
        .await?;
        f.as_ref().map(periodo_desde).transpose()
    }

    /// Último periodo del emisor (abierto o no).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn ultimo_periodo(
        &self,
        emisor_id: Uuid,
    ) -> Result<Option<PeriodoContingencia>, ErrorStore> {
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNAS} FROM periodos_contingencia
              WHERE emisor_id = $1 ORDER BY iniciado_en DESC, id LIMIT 1"
        )))
        .bind(emisor_id)
        .fetch_optional(self.pool())
        .await?;
        f.as_ref().map(periodo_desde).transpose()
    }

    /// Abre un periodo (autocommit, auditado) si el emisor no tiene uno
    /// abierto. Devuelve el periodo abierto y si es nuevo.
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] (motivo u operador);
    /// [`ErrorStore::SinRangoVigente`] si no hay periodo abierto ni rango de
    /// contingencia utilizable; [`ErrorStore::Bd`].
    pub async fn activar_contingencia(
        &self,
        emisor_id: Uuid,
        origen: OrigenContingencia,
        motivo: &str,
        por: &str,
    ) -> Result<(PeriodoContingencia, bool), ErrorStore> {
        let mut tx = self.pool().begin().await?;
        let r = activar(&mut tx, emisor_id, origen, motivo, por).await?;
        tx.commit().await?;
        Ok(r)
    }

    /// Activación automática (circuit breaker): abre un periodo para cada
    /// emisor activo que no tenga uno y sí un rango de contingencia
    /// utilizable, auditado. Devuelve los nuevos.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn activar_contingencia_automatica(
        &self,
        motivo: &str,
        por: &str,
    ) -> Result<Vec<PeriodoContingencia>, ErrorStore> {
        if !motivo_valido(motivo) || !operador_valido(por) {
            return Err(ErrorStore::DatoInvalido("motivo u operador"));
        }
        let mut tx = self.pool().begin().await?;
        let filas = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO periodos_contingencia (id, emisor_id, origen, motivo, iniciado_por, plazo_horas)
             SELECT gen_random_uuid(), e.id, 'automatico', $1, $2, $3
               FROM emisores e WHERE e.activo AND {}
                AND NOT EXISTS (SELECT 1 FROM periodos_contingencia p
                                 WHERE p.emisor_id = e.id AND p.restablecido_en IS NULL)
             ON CONFLICT (emisor_id) WHERE restablecido_en IS NULL DO NOTHING
             RETURNING {COLUMNAS}",
            con_rango!("e.id")
        )))
        .bind(motivo)
        .bind(por)
        .bind(PLAZO_HORAS)
        .fetch_all(&mut *tx)
        .await?;
        let periodos = filas
            .iter()
            .map(periodo_desde)
            .collect::<Result<Vec<_>, _>>()?;
        for p in &periodos {
            auditoria::registrar(
                &mut tx,
                &EventoAuditoria::nuevo(p.emisor_id, "contingencia.activada", Some(p.id))
                    .con("origen", p.origen.as_str())
                    .con("motivo", p.motivo.clone())
                    .con("por", p.iniciado_por.clone()),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(periodos)
    }

    /// Emisores activos sin periodo abierto ni rango de contingencia
    /// utilizable: la activación automática no los cubre.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn emisores_sin_rango_contingencia(&self) -> Result<i64, ErrorStore> {
        Ok(sqlx::query_scalar(concat!(
            "SELECT count(*) FROM emisores e WHERE e.activo AND NOT ",
            con_rango!("e.id"),
            " AND NOT EXISTS (SELECT 1 FROM periodos_contingencia p
                               WHERE p.emisor_id = e.id AND p.restablecido_en IS NULL)"
        ))
        .fetch_one(self.pool())
        .await?)
    }

    /// Libera los `enviar_dian` retenidos de los periodos ya restablecidos
    /// (barrido del worker). `disponible_en` = instante del
    /// restablecimiento: van antes que lo emitido después y, entre ellos, en
    /// orden de `id` (el de emisión). Devuelve cuántos liberó.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn liberar_contingencia(&self) -> Result<u64, ErrorStore> {
        Ok(sqlx::query(
            "UPDATE outbox o SET disponible_en = p.restablecido_en
               FROM documentos_contingencia dc
               JOIN periodos_contingencia p ON p.id = dc.periodo_id
              WHERE o.documento_id = dc.documento_id
                AND o.disponible_en = 'infinity'
                AND o.completado_en IS NULL AND o.fallido_en IS NULL
                AND p.restablecido_en IS NOT NULL",
        )
        .execute(self.pool())
        .await?
        .rows_affected())
    }

    /// Resumen de los documentos de contingencia sin resolver (de un
    /// emisor, o de todos con `None`). `aviso`: margen antes del límite a
    /// partir del cual un documento cuenta como "por vencer".
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn resumen_contingencia(
        &self,
        emisor_id: Option<Uuid>,
        aviso: Duration,
    ) -> Result<ResumenContingencia, ErrorStore> {
        let f = sqlx::query(
            "WITH pendientes AS (
                SELECT p.restablecido_en, d.estado = 'rechazado' AS rechazado,
                       p.restablecido_en + p.plazo_horas * interval '1 hour' AS limite
                  FROM documentos_contingencia dc
                  JOIN periodos_contingencia p ON p.id = dc.periodo_id
                  JOIN documentos d ON d.id = dc.documento_id
                 WHERE (d.estado NOT IN ('aceptado', 'rechazado')
                        OR (d.estado = 'rechazado' AND d.tipo_documento = '03'
                            AND NOT EXISTS (SELECT 1 FROM documentos_contingencia n
                                             WHERE n.reemplaza_id = dc.documento_id)))
                   AND ($1::uuid IS NULL OR dc.emisor_id = $1))
             SELECT
                (SELECT count(*) FROM periodos_contingencia
                  WHERE restablecido_en IS NULL AND ($1::uuid IS NULL OR emisor_id = $1)) AS abiertos,
                (SELECT count(*) FROM documentos_contingencia dc
                   JOIN documentos d ON d.id = dc.documento_id
                  WHERE d.estado = 'rechazado'
                    AND NOT EXISTS (SELECT 1 FROM documentos_contingencia n
                                     WHERE n.reemplaza_id = dc.documento_id)
                    AND ($1::uuid IS NULL OR dc.emisor_id = $1)) AS rechazados,
                (SELECT count(*) FROM documentos_contingencia dc
                   JOIN documentos d ON d.id = dc.documento_id
                  WHERE d.estado = 'rechazado'
                    AND ($1::uuid IS NULL OR dc.emisor_id = $1)) AS rechazos,
                count(*) FILTER (WHERE restablecido_en IS NULL AND NOT rechazado) AS retenidos,
                count(*) FILTER (WHERE restablecido_en IS NOT NULL AND now() <= limite) AS en_plazo,
                count(*) FILTER (WHERE restablecido_en IS NOT NULL AND now() <= limite
                                   AND limite - now() <= $2 * interval '1 millisecond') AS por_vencer,
                count(*) FILTER (WHERE restablecido_en IS NOT NULL AND now() > limite) AS vencidos,
                min(limite) FILTER (WHERE restablecido_en IS NOT NULL) AS proximo
               FROM pendientes",
        )
        .bind(emisor_id)
        .bind(ms(aviso))
        .fetch_one(self.pool())
        .await?;
        Ok(ResumenContingencia {
            periodos_abiertos: f.try_get("abiertos")?,
            retenidos: f.try_get("retenidos")?,
            en_plazo: f.try_get("en_plazo")?,
            por_vencer: f.try_get("por_vencer")?,
            vencidos: f.try_get("vencidos")?,
            rechazados: f.try_get("rechazados")?,
            rechazos: f.try_get("rechazos")?,
            proximo_limite: f.try_get("proximo")?,
        })
    }

    /// Transcripción que `documento_id` reemplaza y la que lo reemplazó.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn cadena_transcripcion(
        &self,
        documento_id: Uuid,
    ) -> Result<(Option<Uuid>, Option<Uuid>), ErrorStore> {
        Ok(sqlx::query_as(
            "SELECT (SELECT reemplaza_id FROM documentos_contingencia WHERE documento_id = $1),
                    (SELECT documento_id FROM documentos_contingencia WHERE reemplaza_id = $1)",
        )
        .bind(documento_id)
        .fetch_one(self.pool())
        .await?)
    }

    /// `true` si el documento se emitió en contingencia.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn es_de_contingencia(&self, documento_id: Uuid) -> Result<bool, ErrorStore> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM documentos_contingencia WHERE documento_id = $1)",
        )
        .bind(documento_id)
        .fetch_one(self.pool())
        .await?)
    }
}

async fn activar(
    tx: &mut sqlx::PgConnection,
    emisor_id: Uuid,
    origen: OrigenContingencia,
    motivo: &str,
    por: &str,
) -> Result<(PeriodoContingencia, bool), ErrorStore> {
    if !motivo_valido(motivo) || !operador_valido(por) {
        return Err(ErrorStore::DatoInvalido("motivo u operador"));
    }
    let nuevo = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO periodos_contingencia (id, emisor_id, origen, motivo, iniciado_por, plazo_horas)
         SELECT $1, $2, $3, $4, $5, $6 WHERE {}
         ON CONFLICT (emisor_id) WHERE restablecido_en IS NULL DO NOTHING
         RETURNING {COLUMNAS}",
        con_rango!("$2")
    )))
    .bind(Uuid::new_v4())
    .bind(emisor_id)
    .bind(origen.as_str())
    .bind(motivo)
    .bind(por)
    .bind(PLAZO_HORAS)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(f) = nuevo {
        let p = periodo_desde(&f)?;
        auditoria::registrar(
            tx,
            &EventoAuditoria::nuevo(emisor_id, "contingencia.activada", Some(p.id))
                .con("origen", origen.as_str())
                .con("motivo", motivo.to_owned())
                .con("por", por.to_owned()),
        )
        .await?;
        return Ok((p, true));
    }
    let f = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNAS} FROM periodos_contingencia
          WHERE emisor_id = $1 AND restablecido_en IS NULL"
    )))
    .bind(emisor_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ErrorStore::SinRangoVigente(ClaseDocumento::Factura))?;
    Ok((periodo_desde(&f)?, false))
}

impl EmisionEnCurso {
    /// Abre un periodo en esta transacción (con la llave de idempotencia
    /// del endpoint): el periodo abierto y si es nuevo.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn activar_contingencia(
        &mut self,
        origen: OrigenContingencia,
        motivo: &str,
        por: &str,
    ) -> Result<(PeriodoContingencia, bool), ErrorStore> {
        let emisor = self.emisor_id;
        activar(&mut self.tx, emisor, origen, motivo, por).await
    }

    /// Cierra el periodo abierto (el inconveniente se superó): empieza a
    /// correr el plazo de transmisión. Espera a las emisiones en curso que
    /// lo tienen bloqueado (`FOR SHARE`). `None` si no había uno abierto.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn restablecer_contingencia(
        &mut self,
        por: &str,
    ) -> Result<Option<PeriodoContingencia>, ErrorStore> {
        if !operador_valido(por) {
            return Err(ErrorStore::DatoInvalido("operador"));
        }
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE periodos_contingencia
                SET restablecido_en = now(), restablecido_por = $2
              WHERE emisor_id = $1 AND restablecido_en IS NULL
             RETURNING {COLUMNAS}"
        )))
        .bind(self.emisor_id)
        .bind(por)
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(f) = f else {
            return Ok(None);
        };
        let p = periodo_desde(&f)?;
        let documentos: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM documentos_contingencia WHERE periodo_id = $1",
        )
        .bind(p.id)
        .fetch_one(&mut *self.tx)
        .await?;
        auditoria::registrar(
            &mut self.tx,
            &EventoAuditoria::nuevo(self.emisor_id, "contingencia.restablecida", Some(p.id))
                .con("por", por.to_owned())
                .con("documentos", documentos.to_string())
                .con("plazo_horas", p.plazo_horas.to_string()),
        )
        .await?;
        Ok(Some(p))
    }

    /// Periodo abierto del emisor, bloqueado `FOR SHARE` hasta el `COMMIT`
    /// (un restablecimiento concurrente espera a esta emisión). `None` si
    /// no hay periodo abierto.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn bloquear_periodo_abierto(&mut self) -> Result<Option<Uuid>, ErrorStore> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM periodos_contingencia
              WHERE emisor_id = $1 AND restablecido_en IS NULL
              FOR SHARE",
        )
        .bind(self.emisor_id)
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    /// Asocia el documento al periodo (el trigger exige periodo abierto y
    /// mismo emisor).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_en_contingencia(
        &mut self,
        documento_id: Uuid,
        periodo_id: Uuid,
    ) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO documentos_contingencia (documento_id, periodo_id, emisor_id)
             VALUES ($1, $2, $3)",
        )
        .bind(documento_id)
        .bind(periodo_id)
        .bind(self.emisor_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Factura tipo 03 rechazada que se quiere volver a transcribir, con los
    /// datos de la factura de talonario original (la primera de la cadena).
    /// `None` si no existe para el emisor o no es de contingencia.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn transcripcion_previa(
        &mut self,
        documento_id: Uuid,
    ) -> Result<Option<TranscripcionPrevia>, ErrorStore> {
        let fila = sqlx::query(
            "SELECT dc.periodo_id, d.tipo_documento, d.estado, d.moneda, d.valor_total,
                    a.identificacion_hmac, t.id AS talonario_id, t.numero, t.cufe, t.emitido_en,
                    (SELECT n.documento_id FROM documentos_contingencia n
                      WHERE n.reemplaza_id = dc.documento_id) AS reemplazada_por
               FROM documentos_contingencia dc
               JOIN documentos d ON d.id = dc.documento_id
               JOIN adquirentes a ON a.id = d.adquirente_id
               JOIN documentos t ON t.id = coalesce(dc.talonario_id, dc.documento_id)
              WHERE dc.documento_id = $1 AND dc.emisor_id IS NOT DISTINCT FROM $2",
        )
        .bind(documento_id)
        .bind(self.emisor_id)
        .fetch_optional(&mut *self.tx)
        .await?;
        fila.map(|f| {
            Ok(TranscripcionPrevia {
                periodo_id: f.try_get("periodo_id")?,
                tipo_documento: f.try_get("tipo_documento")?,
                estado: EstadoDocumento::desde_bd(f.try_get("estado")?)?,
                moneda: f.try_get("moneda")?,
                valor_total: f.try_get("valor_total")?,
                adquirente_huella: f.try_get("identificacion_hmac")?,
                talonario_id: f.try_get("talonario_id")?,
                talonario_numero: f.try_get("numero")?,
                talonario_cude: f.try_get("cufe")?,
                talonario_emitido_en: f.try_get("emitido_en")?,
                reemplazada_por: f.try_get("reemplazada_por")?,
            })
        })
        .transpose()
    }

    /// Asocia `documento_id` al periodo de la transcripción rechazada
    /// `reemplaza_id`, aunque ya se haya restablecido. `false` si otra
    /// petición la volvió a transcribir antes.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_transcripcion(
        &mut self,
        documento_id: Uuid,
        reemplaza_id: Uuid,
        previa: &TranscripcionPrevia,
    ) -> Result<bool, ErrorStore> {
        let n = sqlx::query(
            "INSERT INTO documentos_contingencia
                    (documento_id, periodo_id, emisor_id, reemplaza_id, talonario_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (reemplaza_id) DO NOTHING",
        )
        .bind(documento_id)
        .bind(previa.periodo_id)
        .bind(self.emisor_id)
        .bind(reemplaza_id)
        .bind(previa.talonario_id)
        .execute(&mut *self.tx)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Encola un evento **retenido** (`disponible_en = 'infinity'`) hasta
    /// que el worker lo libere ([`Store::liberar_contingencia`]).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn encolar_retenido(
        &mut self,
        documento_id: Uuid,
        evento: EventoOutbox,
    ) -> Result<i64, ErrorStore> {
        Ok(sqlx::query_scalar(
            "INSERT INTO outbox (documento_id, evento, disponible_en)
             VALUES ($1, $2, 'infinity') RETURNING id",
        )
        .bind(documento_id)
        .bind(evento.as_str())
        .fetch_one(&mut *self.tx)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motivos_y_operadores() {
        assert!(motivo_valido("falla-firmador"));
        assert!(motivo_valido("circuito.dian_abierto"));
        assert!(!motivo_valido(""));
        assert!(!motivo_valido("Con Mayúsculas"));
        assert!(!motivo_valido("-empieza-con-guion"));
        assert!(!motivo_valido(&"a".repeat(65)));
        assert!(operador_valido("erp-1"));
        assert!(!operador_valido("con espacio"));
    }

    #[test]
    fn plazo_corre_desde_el_restablecimiento() {
        let t = time::macros::datetime!(2026-12-23 10:00:00 UTC);
        let mut p = PeriodoContingencia {
            id: Uuid::nil(),
            emisor_id: Uuid::nil(),
            origen: OrigenContingencia::Manual,
            motivo: "falla-red".into(),
            iniciado_por: "erp".into(),
            iniciado_en: t,
            restablecido_por: None,
            restablecido_en: None,
            plazo_horas: PLAZO_HORAS,
        };
        assert!(p.abierto());
        assert_eq!(p.plazo_hasta(), None);
        p.restablecido_en = Some(t + time::Duration::hours(3));
        assert_eq!(
            p.plazo_hasta(),
            Some(time::macros::datetime!(2026-12-25 13:00:00 UTC))
        );
    }
}
