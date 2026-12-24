//! Interfaz del worker para la parte B: nombres de archivo de la DIAN
//! (consecutivo por emisor, tipo y año) y entregas al adquirente
//! (idempotencia del correo). Migración `20261220000001_worker_entrega`.
//!
//! Solo el rol `fe_worker` tiene `INSERT`/`UPDATE` sobre estas tablas.

use sqlx::Row as _;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Store;
use crate::error::ErrorStore;
use crate::outbox::TransaccionOutbox;

/// Estado de la entrega al adquirente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstadoEntrega {
    /// Se confirmó el intento antes de hablar con el SMTP; no se sabe si
    /// salió (o falló y se reintentará).
    Enviando,
    /// El servidor SMTP aceptó el mensaje.
    Enviado,
    /// El adquirente no tiene correo: no hay a quién enviarlo.
    SinCorreo,
}

impl EstadoEntrega {
    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enviando => "enviando",
            Self::Enviado => "enviado",
            Self::SinCorreo => "sin_correo",
        }
    }

    fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        match s {
            "enviando" => Ok(Self::Enviando),
            "enviado" => Ok(Self::Enviado),
            "sin_correo" => Ok(Self::SinCorreo),
            _ => Err(ErrorStore::DatoInvalido("estado de entrega")),
        }
    }
}

/// Canal de entrega al adquirente: la electrónica normal (`AttachedDocument`
/// y PDF tras la validación, tabla `entregas`) o la representación gráfica
/// de la factura de talonario expedida en contingencia (PDF sin validar,
/// tabla `entregas_contingencia`). Cada una tiene su propio `Message-ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanalEntrega {
    /// `entregas`.
    Electronica,
    /// `entregas_contingencia`.
    Contingencia,
}

impl CanalEntrega {
    const fn tabla(self) -> &'static str {
        match self {
            Self::Electronica => "entregas",
            Self::Contingencia => "entregas_contingencia",
        }
    }
}

/// Entrega registrada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entrega {
    /// Estado.
    pub estado: EstadoEntrega,
    /// `Message-ID` fijo del correo.
    pub message_id: String,
    /// Intentos de envío.
    pub intentos: i32,
    /// Cuándo lo aceptó el SMTP.
    pub enviado_en: Option<OffsetDateTime>,
}

/// Nombre de archivo asignado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivoAsignado {
    /// Consecutivo (1 a `FFFFFFFF`).
    pub consecutivo: u32,
    /// Nombre completo (`fv…xml`, `z…zip`, ...).
    pub nombre: String,
}

const TIPOS: [&str; 6] = ["fv", "nc", "nd", "ar", "ad", "z"];

impl Store {
    /// NIT del emisor (activo o no: el worker termina lo que ya emitió).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn nit_emisor(&self, emisor_id: Uuid) -> Result<Option<String>, ErrorStore> {
        Ok(sqlx::query_scalar("SELECT nit FROM emisores WHERE id = $1")
            .bind(emisor_id)
            .fetch_optional(self.pool())
            .await?)
    }

    /// Nombre del archivo `tipo` del documento: si ya tiene uno lo
    /// devuelve; si no, toma el siguiente consecutivo del emisor para ese
    /// tipo y año y guarda el nombre que arma `armar(consecutivo)`. Todo en
    /// una transacción (la fila del contador queda bloqueada hasta el
    /// `COMMIT`: dos workers no obtienen el mismo número).
    ///
    /// # Errors
    /// [`ErrorStore::DatoInvalido`] si el tipo o el nombre no son válidos;
    /// [`ErrorStore::Bd`].
    pub async fn nombre_archivo(
        &self,
        emisor_id: Uuid,
        documento_id: Uuid,
        tipo: &'static str,
        anio: i32,
        armar: impl FnOnce(u32) -> Option<String> + Send,
    ) -> Result<ArchivoAsignado, ErrorStore> {
        if !TIPOS.contains(&tipo) {
            return Err(ErrorStore::DatoInvalido("tipo de archivo"));
        }
        let anio = i16::try_from(anio).map_err(|_| ErrorStore::DatoInvalido("año"))?;
        let mut tx = self.pool().begin().await?;
        if let Some(f) = sqlx::query(
            "SELECT consecutivo, nombre FROM archivos_documento WHERE documento_id = $1 AND tipo = $2",
        )
        .bind(documento_id)
        .bind(tipo)
        .fetch_optional(&mut *tx)
        .await?
        {
            let c: i64 = f.try_get("consecutivo")?;
            return Ok(ArchivoAsignado {
                consecutivo: u32::try_from(c).map_err(|_| ErrorStore::DatoInvalido("consecutivo"))?,
                nombre: f.try_get("nombre")?,
            });
        }
        let c: i64 = sqlx::query_scalar(
            "INSERT INTO consecutivos_archivo (emisor_id, tipo, anio, ultimo) VALUES ($1, $2, $3, 1)
             ON CONFLICT (emisor_id, tipo, anio)
             DO UPDATE SET ultimo = consecutivos_archivo.ultimo + 1
             RETURNING ultimo",
        )
        .bind(emisor_id)
        .bind(tipo)
        .bind(anio)
        .fetch_one(&mut *tx)
        .await?;
        let consecutivo = u32::try_from(c).map_err(|_| ErrorStore::DatoInvalido("consecutivo"))?;
        let nombre = armar(consecutivo).ok_or(ErrorStore::DatoInvalido("nombre de archivo"))?;
        sqlx::query(
            "INSERT INTO archivos_documento (documento_id, tipo, anio, consecutivo, nombre)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(documento_id)
        .bind(tipo)
        .bind(anio)
        .bind(c)
        .bind(&nombre)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ArchivoAsignado {
            consecutivo,
            nombre,
        })
    }

    /// Entrega del documento, si hay.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn entrega(&self, documento_id: Uuid) -> Result<Option<Entrega>, ErrorStore> {
        self.entrega_en(CanalEntrega::Electronica, documento_id)
            .await
    }

    /// Entrega del documento por `canal`, si hay.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn entrega_en(
        &self,
        canal: CanalEntrega,
        documento_id: Uuid,
    ) -> Result<Option<Entrega>, ErrorStore> {
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT estado, message_id, intentos, enviado_en FROM {} WHERE documento_id = $1",
            canal.tabla()
        )))
        .bind(documento_id)
        .fetch_optional(self.pool())
        .await?;
        f.as_ref().map(entrega_desde).transpose()
    }

    /// Estado de la entrega que ve el cliente de la API (sin datos
    /// personales): `enviado` o `sin_correo` si terminó; `fallida` si el
    /// último evento de entrega del documento quedó fallido (intentos
    /// agotados o error no reintentable: requiere que el operador lo
    /// reencole); `enviando` si hubo intentos; `pendiente` si hay un evento
    /// de entrega sin intentos todavía; `None` si aún no aplica (documento
    /// no aceptado).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn estado_entrega_cliente(
        &self,
        documento_id: Uuid,
    ) -> Result<Option<&'static str>, ErrorStore> {
        let f = sqlx::query(
            "SELECT (SELECT estado FROM entregas WHERE documento_id = $1) AS entrega,
                    (SELECT fallido_en IS NOT NULL FROM outbox
                      WHERE documento_id = $1 AND evento = 'entregar_adquirente'
                      ORDER BY id DESC LIMIT 1) AS fallido",
        )
        .bind(documento_id)
        .fetch_one(self.pool())
        .await?;
        let entrega: Option<String> = f.try_get("entrega")?;
        let fallido: Option<bool> = f.try_get("fallido")?;
        Ok(match (entrega.as_deref(), fallido) {
            (Some("enviado"), _) => Some("enviado"),
            (Some("sin_correo"), _) => Some("sin_correo"),
            (_, Some(true)) => Some("fallida"),
            (Some(_), _) => Some("enviando"),
            (None, Some(false)) => Some("pendiente"),
            (None, None) => None,
        })
    }

    /// Estado de la entrega para la API (columnas sin datos personales).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn estado_entrega(
        &self,
        documento_id: Uuid,
    ) -> Result<Option<EstadoEntrega>, ErrorStore> {
        let e: Option<String> =
            sqlx::query_scalar("SELECT estado FROM entregas WHERE documento_id = $1")
                .bind(documento_id)
                .fetch_optional(self.pool())
                .await?;
        e.as_deref().map(EstadoEntrega::desde_bd).transpose()
    }

    /// Marca la entrega como `enviado` (autocommit, inmediatamente después
    /// de que el SMTP acepta el mensaje).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`]; [`ErrorStore::NoEncontrado`].
    pub async fn marcar_correo_enviado(&self, documento_id: Uuid) -> Result<(), ErrorStore> {
        self.marcar_correo_enviado_en(CanalEntrega::Electronica, documento_id)
            .await
    }

    /// [`Store::marcar_correo_enviado`] por `canal`.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`]; [`ErrorStore::NoEncontrado`].
    pub async fn marcar_correo_enviado_en(
        &self,
        canal: CanalEntrega,
        documento_id: Uuid,
    ) -> Result<(), ErrorStore> {
        let n = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {} SET estado = 'enviado', enviado_en = now(), ultimo_error = NULL
              WHERE documento_id = $1 AND estado = 'enviando'",
            canal.tabla()
        )))
        .bind(documento_id)
        .execute(self.pool())
        .await?
        .rows_affected();
        if n == 1 {
            Ok(())
        } else {
            Err(ErrorStore::NoEncontrado)
        }
    }

    /// Guarda el código del último error de envío (sin datos).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_error_correo(
        &self,
        documento_id: Uuid,
        codigo: &str,
    ) -> Result<(), ErrorStore> {
        self.registrar_error_correo_en(CanalEntrega::Electronica, documento_id, codigo)
            .await
    }

    /// [`Store::registrar_error_correo`] por `canal`.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_error_correo_en(
        &self,
        canal: CanalEntrega,
        documento_id: Uuid,
        codigo: &str,
    ) -> Result<(), ErrorStore> {
        let codigo: String = codigo.chars().take(200).collect();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {} SET ultimo_error = $2 WHERE documento_id = $1 AND estado = 'enviando'",
            canal.tabla()
        )))
        .bind(documento_id)
        .bind(codigo)
        .execute(self.pool())
        .await?;
        Ok(())
    }
}

fn entrega_desde(f: &sqlx::postgres::PgRow) -> Result<Entrega, ErrorStore> {
    Ok(Entrega {
        estado: EstadoEntrega::desde_bd(f.try_get("estado")?)?,
        message_id: f.try_get("message_id")?,
        intentos: f.try_get("intentos")?,
        enviado_en: f.try_get("enviado_en")?,
    })
}

impl TransaccionOutbox {
    /// Registra un intento de envío **antes** de hablar con el SMTP, en la
    /// transacción del evento (fencing: solo el dueño vigente del lease;
    /// confirmar con [`TransaccionOutbox::confirmar`]): crea la entrega en
    /// `enviando` o suma un intento. Devuelve la entrega resultante; si ya
    /// estaba `enviado` o `sin_correo` no la toca (no se debe reenviar).
    ///
    /// # Errors
    /// [`ErrorStore::Duplicado`] si el `Message-ID` ya es de otro documento;
    /// [`ErrorStore::Bd`].
    pub async fn iniciar_envio_correo(&mut self, message_id: &str) -> Result<Entrega, ErrorStore> {
        self.iniciar_envio_correo_en(CanalEntrega::Electronica, message_id)
            .await
    }

    /// [`TransaccionOutbox::iniciar_envio_correo`] por `canal`.
    ///
    /// # Errors
    /// Los de [`TransaccionOutbox::iniciar_envio_correo`].
    pub async fn iniciar_envio_correo_en(
        &mut self,
        canal: CanalEntrega,
        message_id: &str,
    ) -> Result<Entrega, ErrorStore> {
        let id = self.trabajo().documento()?;
        let t = canal.tabla();
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {t} (documento_id, estado, message_id, intentos)
             VALUES ($1, 'enviando', $2, 1)
             ON CONFLICT (documento_id) DO UPDATE
                SET intentos = {t}.intentos + 1
              WHERE {t}.estado = 'enviando'
             RETURNING estado, message_id, intentos, enviado_en"
        )))
        .bind(id)
        .bind(message_id)
        .fetch_optional(self.conexion())
        .await?;
        if let Some(f) = f {
            return entrega_desde(&f);
        }
        // Ya terminada: se devuelve como está.
        let f = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT estado, message_id, intentos, enviado_en FROM {t} WHERE documento_id = $1"
        )))
        .bind(id)
        .fetch_optional(self.conexion())
        .await?
        .ok_or(ErrorStore::NoEncontrado)?;
        entrega_desde(&f)
    }

    /// Registra que el adquirente no tiene correo (entrega terminada sin
    /// envío), en la transacción del evento.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_sin_correo(&mut self, message_id: &str) -> Result<(), ErrorStore> {
        self.registrar_sin_correo_en(CanalEntrega::Electronica, message_id)
            .await
    }

    /// [`TransaccionOutbox::registrar_sin_correo`] por `canal`.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_sin_correo_en(
        &mut self,
        canal: CanalEntrega,
        message_id: &str,
    ) -> Result<(), ErrorStore> {
        let id = self.trabajo().documento()?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {} (documento_id, estado, message_id, intentos)
             VALUES ($1, 'sin_correo', $2, 0)
             ON CONFLICT (documento_id) DO NOTHING",
            canal.tabla()
        )))
        .bind(id)
        .bind(message_id)
        .execute(self.conexion())
        .await?;
        Ok(())
    }
}
