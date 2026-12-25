//! Transacción de emisión: idempotencia, número, documento, artefacto,
//! outbox y auditoría, todo con un único `COMMIT`.
//!
//! Orden que sigue la API (ver `fe-api`):
//!
//! 1. [`Store::iniciar_emision`]: reserva la llave de idempotencia. Una
//!    petición concurrente con la misma llave espera en el índice único
//!    hasta que esta transacción termine; si confirma, la otra recibe la
//!    respuesta guardada; si se revierte, la otra continúa como nueva.
//! 2. [`EmisionEnCurso::asignar_numero`]: `SELECT ... FOR UPDATE` del rango.
//! 3. (fuera de la base) generar, firmar y verificar el XML.
//! 4. [`EmisionEnCurso::guardar_adquirente`], [`EmisionEnCurso::registrar_documento`],
//!    [`EmisionEnCurso::registrar_artefacto`], [`EmisionEnCurso::encolar`].
//! 5. (fuera de la base) subir el XML al almacén.
//! 6. [`EmisionEnCurso::auditar`] y [`EmisionEnCurso::guardar_respuesta`].
//! 7. [`EmisionEnCurso::confirmar`].
//!
//! Si algo falla antes del paso 7 la transacción se revierte al soltar
//! [`EmisionEnCurso`]: el número vuelve al rango y no queda documento.

use std::time::Duration;

use sqlx::{Postgres, Row as _, Transaction};
use time::Date;
use uuid::Uuid;

use crate::Store;
use crate::auditoria::{self, EventoAuditoria};
use crate::error::ErrorStore;
use crate::modelo::{
    ClaseDocumento, EstadoDocumento, EventoOutbox, FacturaReferenciable, NuevoArtefacto,
    NuevoDocumento, NumeroAsignado,
};
use crate::pii::AdquirenteCifrado;

/// Respuesta guardada para una llave de idempotencia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespuestaGuardada {
    /// Estado HTTP.
    pub estado_http: u16,
    /// Cuerpo (bytes exactos).
    pub cuerpo: Vec<u8>,
    /// Documento creado.
    pub documento_id: Option<Uuid>,
}

/// Resultado de [`Store::iniciar_emision`].
#[derive(Debug)]
pub enum InicioEmision {
    /// Llave nueva (o vencida): la transacción está abierta.
    Nueva(EmisionEnCurso),
    /// Misma llave y mismo hash: la respuesta original.
    Repetida(RespuestaGuardada),
    /// Misma llave con otra petición.
    Conflicto,
}

/// Resultado de [`Store::consultar_idempotencia`] (lectura sin bloqueo,
/// antes de abrir la transacción).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoIdempotencia {
    /// No hay fila vigente (o es de otra transacción aún no confirmada): se
    /// sigue con [`Store::iniciar_emision`], que decide con el índice único.
    Libre,
    /// Misma llave, mismo hash y respuesta guardada.
    Repetida(RespuestaGuardada),
    /// Misma llave con otra petición.
    Conflicto,
}

/// Transacción de emisión abierta. Se revierte si se suelta sin
/// [`EmisionEnCurso::confirmar`].
#[derive(Debug)]
pub struct EmisionEnCurso {
    pub(crate) tx: Transaction<'static, Postgres>,
    pub(crate) emisor_id: Uuid,
    llave: Option<String>,
}

impl Store {
    /// Abre la transacción de emisión y reserva la llave de idempotencia
    /// `(emisor, llave)` con `hash_peticion` por `vigencia`.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn iniciar_emision(
        &self,
        emisor_id: Uuid,
        llave: &str,
        hash_peticion: &[u8; 32],
        vigencia: Duration,
    ) -> Result<InicioEmision, ErrorStore> {
        let mut tx = self.pool().begin().await?;
        let vigencia_ms = i64::try_from(vigencia.as_millis()).unwrap_or(i64::MAX);
        // Si la fila existe y no venció, `DO UPDATE ... WHERE` no la toca y no
        // devuelve nada. Si otra transacción la está insertando, se espera a
        // que termine (índice único).
        let reservada = sqlx::query(
            "INSERT INTO idempotencia (emisor_id, llave, hash_peticion, creado_en, expira_en)
             VALUES ($1, $2, $3, now(), now() + $4 * interval '1 millisecond')
             ON CONFLICT (emisor_id, llave) DO UPDATE
                SET hash_peticion = EXCLUDED.hash_peticion,
                    creado_en = EXCLUDED.creado_en,
                    expira_en = EXCLUDED.expira_en,
                    estado_http = NULL,
                    respuesta = NULL,
                    documento_id = NULL
              WHERE idempotencia.expira_en <= now()
             RETURNING 1",
        )
        .bind(emisor_id)
        .bind(llave)
        .bind(hash_peticion.as_slice())
        .bind(vigencia_ms)
        .fetch_optional(&mut *tx)
        .await?;
        if reservada.is_some() {
            return Ok(InicioEmision::Nueva(EmisionEnCurso {
                tx,
                emisor_id,
                llave: Some(llave.to_owned()),
            }));
        }
        let fila = sqlx::query(
            "SELECT hash_peticion, estado_http, respuesta, documento_id
               FROM idempotencia WHERE emisor_id = $1 AND llave = $2",
        )
        .bind(emisor_id)
        .bind(llave)
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        let hash: Vec<u8> = fila.try_get("hash_peticion")?;
        if hash.as_slice() != hash_peticion.as_slice() {
            return Ok(InicioEmision::Conflicto);
        }
        let estado: Option<i16> = fila.try_get("estado_http")?;
        let cuerpo: Option<Vec<u8>> = fila.try_get("respuesta")?;
        match (estado, cuerpo) {
            (Some(e), Some(c)) => Ok(InicioEmision::Repetida(RespuestaGuardada {
                estado_http: u16::try_from(e).map_err(|_| ErrorStore::DatoInvalido("estado"))?,
                cuerpo: c,
                documento_id: fila.try_get("documento_id")?,
            })),
            // Solo se confirma con respuesta; una fila sin respuesta indica
            // un error de programación.
            _ => Err(ErrorStore::DatoInvalido("idempotencia sin respuesta")),
        }
    }

    /// Lee la llave de idempotencia sin abrir transacción ni bloquear: si la
    /// petición ya se atendió, la API responde sin exigir firmador, sin
    /// validar con la hora actual y sin leer secretos.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn consultar_idempotencia(
        &self,
        emisor_id: Uuid,
        llave: &str,
        hash_peticion: &[u8; 32],
    ) -> Result<EstadoIdempotencia, ErrorStore> {
        let fila = sqlx::query(
            "SELECT hash_peticion, estado_http, respuesta, documento_id
               FROM idempotencia
              WHERE emisor_id = $1 AND llave = $2 AND expira_en > now()",
        )
        .bind(emisor_id)
        .bind(llave)
        .fetch_optional(self.pool())
        .await?;
        let Some(f) = fila else {
            return Ok(EstadoIdempotencia::Libre);
        };
        let hash: Vec<u8> = f.try_get("hash_peticion")?;
        if hash.as_slice() != hash_peticion.as_slice() {
            return Ok(EstadoIdempotencia::Conflicto);
        }
        let estado: Option<i16> = f.try_get("estado_http")?;
        let cuerpo: Option<Vec<u8>> = f.try_get("respuesta")?;
        Ok(match (estado, cuerpo) {
            (Some(e), Some(c)) => EstadoIdempotencia::Repetida(RespuestaGuardada {
                estado_http: u16::try_from(e).map_err(|_| ErrorStore::DatoInvalido("estado"))?,
                cuerpo: c,
                documento_id: f.try_get("documento_id")?,
            }),
            _ => EstadoIdempotencia::Libre,
        })
    }

    /// Referencias de clave técnica de los rangos que podrían asignarse
    /// (activos, vigentes en `hoy`, con números libres) para precargar los
    /// secretos **antes** de abrir la transacción (Vault fuera del bloqueo
    /// del rango).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn referencias_clave_tecnica(
        &self,
        emisor_id: Uuid,
        clase: ClaseDocumento,
        prefijo: Option<&str>,
        hoy: Date,
    ) -> Result<Vec<String>, ErrorStore> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT clave_tecnica_ref FROM rangos_numeracion
              WHERE emisor_id = $1 AND clase = $2 AND activo AND NOT contingencia
                AND ($3::text IS NULL OR prefijo = $3)
                AND vigencia_desde <= $4 AND vigencia_hasta >= $4
                AND siguiente <= hasta AND clave_tecnica_ref IS NOT NULL
              ORDER BY 1 LIMIT 8",
        )
        .bind(emisor_id)
        .bind(clase.as_str())
        .bind(prefijo)
        .bind(hoy)
        .fetch_all(self.pool())
        .await?)
    }

    /// Transacción de emisión sin llave de idempotencia (herramientas
    /// internas y pruebas).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn iniciar_emision_sin_llave(
        &self,
        emisor_id: Uuid,
    ) -> Result<EmisionEnCurso, ErrorStore> {
        Ok(EmisionEnCurso {
            tx: self.pool().begin().await?,
            emisor_id,
            llave: None,
        })
    }
}

impl EmisionEnCurso {
    /// Emisor de la transacción.
    #[must_use]
    pub fn emisor_id(&self) -> Uuid {
        self.emisor_id
    }

    /// Asigna el siguiente consecutivo del rango activo y vigente en `hoy`
    /// (fecha de Colombia) para `clase` y, si se da, `prefijo`. Bloquea el
    /// rango hasta el final de la transacción.
    ///
    /// # Errors
    /// [`ErrorStore::RangoAgotado`] si el único rango vigente está agotado;
    /// [`ErrorStore::SinRangoVigente`] si no hay rango vigente.
    pub async fn asignar_numero(
        &mut self,
        clase: ClaseDocumento,
        prefijo: Option<&str>,
        hoy: Date,
    ) -> Result<NumeroAsignado, ErrorStore> {
        self.asignar_numero_en(clase, prefijo, hoy, false).await
    }

    /// Como [`EmisionEnCurso::asignar_numero`], eligiendo entre los rangos
    /// normales (`contingencia = false`) o los de contingencia (`true`,
    /// solo facturas tipo 03; sin clave técnica). Nunca mezcla: un trigger
    /// exige además que la factura 03 use un rango de contingencia y
    /// viceversa.
    ///
    /// # Errors
    /// Los de [`EmisionEnCurso::asignar_numero`].
    pub async fn asignar_numero_en(
        &mut self,
        clase: ClaseDocumento,
        prefijo: Option<&str>,
        hoy: Date,
        contingencia: bool,
    ) -> Result<NumeroAsignado, ErrorStore> {
        // `siguiente <= hasta` en el WHERE: si otra transacción agota el
        // rango mientras se espera el bloqueo, Postgres vuelve a evaluar la
        // condición sobre la fila actualizada y la descarta.
        let fila = sqlx::query(
            "SELECT id, prefijo, resolucion, desde, hasta, siguiente, vigencia_desde,
                    vigencia_hasta, clave_tecnica_ref
               FROM rangos_numeracion
              WHERE emisor_id = $1 AND clase = $2 AND activo AND contingencia = $5
                AND ($3::text IS NULL OR prefijo = $3)
                AND vigencia_desde <= $4 AND vigencia_hasta >= $4
                AND siguiente <= hasta
              ORDER BY vigencia_desde, desde
              LIMIT 1
              FOR UPDATE",
        )
        .bind(self.emisor_id)
        .bind(clase.as_str())
        .bind(prefijo)
        .bind(hoy)
        .bind(contingencia)
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(f) = fila else {
            let agotado: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM rangos_numeracion
                   WHERE emisor_id = $1 AND clase = $2 AND activo AND contingencia = $5
                     AND ($3::text IS NULL OR prefijo = $3)
                     AND vigencia_desde <= $4 AND vigencia_hasta >= $4)",
            )
            .bind(self.emisor_id)
            .bind(clase.as_str())
            .bind(prefijo)
            .bind(hoy)
            .bind(contingencia)
            .fetch_one(&mut *self.tx)
            .await?;
            return Err(if agotado {
                ErrorStore::RangoAgotado(clase)
            } else {
                ErrorStore::SinRangoVigente(clase)
            });
        };
        let rango_id: Uuid = f.try_get("id")?;
        let consecutivo: i64 = f.try_get("siguiente")?;
        sqlx::query("UPDATE rangos_numeracion SET siguiente = siguiente + 1 WHERE id = $1")
            .bind(rango_id)
            .execute(&mut *self.tx)
            .await?;
        let prefijo: String = f.try_get("prefijo")?;
        Ok(NumeroAsignado {
            rango_id,
            numero: format!("{prefijo}{consecutivo}"),
            prefijo,
            consecutivo,
            resolucion: f.try_get("resolucion")?,
            desde: f.try_get("desde")?,
            hasta: f.try_get("hasta")?,
            vigencia_desde: f.try_get("vigencia_desde")?,
            vigencia_hasta: f.try_get("vigencia_hasta")?,
            clave_tecnica_ref: f.try_get("clave_tecnica_ref")?,
        })
    }

    /// Factura del mismo emisor que una nota puede referenciar.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn factura_referenciable(
        &mut self,
        id: Uuid,
    ) -> Result<Option<FacturaReferenciable>, ErrorStore> {
        let fila = sqlx::query(
            "SELECT d.id, d.numero, d.cufe, d.tipo_documento, d.emitido_en, d.estado,
                    a.identificacion_hmac
               FROM documentos d JOIN adquirentes a ON a.id = d.adquirente_id
              WHERE d.id = $1 AND d.emisor_id IS NOT DISTINCT FROM $2 AND d.clase = 'factura'
                -- En producción no valen las facturas de habilitación.
                AND d.creado_en >= coalesce(
                      (SELECT e.produccion_desde FROM emisores e WHERE e.id = $2), '-infinity')",
        )
        .bind(id)
        .bind(self.emisor_id)
        .fetch_optional(&mut *self.tx)
        .await?;
        fila.map(|f| {
            Ok(FacturaReferenciable {
                id: f.try_get("id")?,
                numero: f.try_get("numero")?,
                cufe: f.try_get("cufe")?,
                tipo_documento: f.try_get("tipo_documento")?,
                emitido_en: f.try_get("emitido_en")?,
                estado: EstadoDocumento::desde_bd(f.try_get("estado")?)?,
                adquirente_huella: f.try_get("identificacion_hmac")?,
            })
        })
        .transpose()
    }

    /// Inserta o actualiza el adquirente; devuelve su id. Al actualizar se
    /// reemplazan **todos** los valores cifrados junto con `clave_version`
    /// (vienen cifrados con la misma llave), así nunca quedan campos de una
    /// versión con la marca de otra. Usa los parámetros y no `EXCLUDED`:
    /// leer `EXCLUDED.*` exigiría `SELECT` sobre las columnas cifradas, que
    /// el rol `fe_api` no tiene.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn guardar_adquirente(&mut self, a: &AdquirenteCifrado) -> Result<Uuid, ErrorStore> {
        if a.emisor_id != self.emisor_id {
            return Err(ErrorStore::DatoInvalido("adquirente de otro emisor"));
        }
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO adquirentes (id, emisor_id, identificacion_hmac, identificacion_cifrada,
                                      razon_social_cifrada, correo_cifrado, clave_version)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (emisor_id, identificacion_hmac) DO UPDATE
                SET identificacion_cifrada = $4,
                    razon_social_cifrada = $5,
                    correo_cifrado = $6,
                    clave_version = $7,
                    actualizado_en = now()
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(self.emisor_id)
        .bind(a.identificacion_hmac.as_slice())
        .bind(&a.identificacion_cifrada)
        .bind(&a.razon_social_cifrada)
        .bind(a.correo_cifrado.as_deref())
        .bind(a.clave_version)
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(id)
    }

    /// Inserta el documento.
    ///
    /// # Errors
    /// [`ErrorStore::Duplicado`] (número o CUFE repetido) o [`ErrorStore::Bd`].
    pub async fn registrar_documento(&mut self, d: &NuevoDocumento) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO documentos (id, emisor_id, rango_id, clase, tipo_documento, prefijo,
                consecutivo, numero, cufe, estado, emitido_en, moneda, valor_bruto,
                base_imponible, valor_impuestos, valor_total, adquirente_id, referencia_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                     $17, $18)",
        )
        .bind(d.id)
        .bind(self.emisor_id)
        .bind(d.numero.rango_id)
        .bind(d.clase.as_str())
        .bind(&d.tipo_documento)
        .bind(&d.numero.prefijo)
        .bind(d.numero.consecutivo)
        .bind(&d.numero.numero)
        .bind(&d.cufe)
        .bind(d.estado.as_str())
        .bind(d.emitido_en)
        .bind(&d.moneda)
        .bind(d.valor_bruto)
        .bind(d.base_imponible)
        .bind(d.valor_impuestos)
        .bind(d.valor_total)
        .bind(d.adquirente_id)
        .bind(d.referencia_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Registra un artefacto (llave y SHA-256).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_artefacto(&mut self, a: &NuevoArtefacto) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO artefactos (id, documento_id, tipo, llave_objeto, sha256, tamano,
                                     tipo_contenido)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(Uuid::new_v4())
        .bind(a.documento_id)
        .bind(a.tipo.as_str())
        .bind(&a.llave_objeto)
        .bind(a.sha256.as_slice())
        .bind(a.tamano)
        .bind(&a.tipo_contenido)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Registra un artefacto **con sus bytes** en la base, pendiente de
    /// subir al almacén (`subido_en` NULL): lo sube el worker después del
    /// COMMIT ([`crate::subidas`]). `contenido` debe corresponder a
    /// `a.sha256` y `a.tamano` (la base exige el tamaño).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_artefacto_pendiente(
        &mut self,
        a: &NuevoArtefacto,
        contenido: &[u8],
    ) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO artefactos (id, documento_id, tipo, llave_objeto, sha256, tamano,
                                     tipo_contenido, contenido, subido_en)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)",
        )
        .bind(Uuid::new_v4())
        .bind(a.documento_id)
        .bind(a.tipo.as_str())
        .bind(&a.llave_objeto)
        .bind(a.sha256.as_slice())
        .bind(a.tamano)
        .bind(&a.tipo_contenido)
        .bind(contenido)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Encola un evento para el worker en esta misma transacción.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn encolar(
        &mut self,
        documento_id: Uuid,
        evento: EventoOutbox,
    ) -> Result<i64, ErrorStore> {
        Ok(sqlx::query_scalar(
            "INSERT INTO outbox (documento_id, evento) VALUES ($1, $2) RETURNING id",
        )
        .bind(documento_id)
        .bind(evento.as_str())
        .fetch_one(&mut *self.tx)
        .await?)
    }

    /// Registra un evento de auditoría (hacerlo al final: bloquea la cabeza
    /// de la cadena hasta el `COMMIT`).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn auditar(&mut self, ev: &EventoAuditoria) -> Result<(), ErrorStore> {
        if ev.emisor_id != self.emisor_id {
            return Err(ErrorStore::DatoInvalido("evento de otro emisor"));
        }
        auditoria::registrar(&mut self.tx, ev).await
    }

    /// Guarda la respuesta de la llave de idempotencia (no hace nada sin
    /// llave).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn guardar_respuesta(
        &mut self,
        estado_http: u16,
        cuerpo: &[u8],
        documento_id: Option<Uuid>,
    ) -> Result<(), ErrorStore> {
        let Some(llave) = &self.llave else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE idempotencia SET estado_http = $3, respuesta = $4, documento_id = $5
              WHERE emisor_id = $1 AND llave = $2",
        )
        .bind(self.emisor_id)
        .bind(llave)
        .bind(i16::try_from(estado_http).map_err(|_| ErrorStore::DatoInvalido("estado"))?)
        .bind(cuerpo)
        .bind(documento_id)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Confirma la transacción.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn confirmar(self) -> Result<(), ErrorStore> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Revierte explícitamente (equivale a soltarla).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn revertir(self) -> Result<(), ErrorStore> {
        self.tx.rollback().await?;
        Ok(())
    }
}
