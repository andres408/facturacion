//! Consultas y operaciones fuera de la transacción de emisión.

use sqlx::Row as _;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use secrecy::SecretString;

use crate::Store;
use crate::auditoria::{self, EventoAuditoria};
use crate::error::ErrorStore;
use crate::modelo::{
    Artefacto, ClaseDocumento, DocumentoGuardado, Emisor, EstadoDocumento, NuevoEmisor, NuevoRango,
    TipoArtefacto,
};
use crate::pii::ClavePii;

fn documento_desde(f: &PgRow) -> Result<DocumentoGuardado, ErrorStore> {
    Ok(DocumentoGuardado {
        id: f.try_get("id")?,
        emisor_id: f.try_get("emisor_id")?,
        clase: ClaseDocumento::desde_bd(f.try_get("clase")?)?,
        tipo_documento: f.try_get("tipo_documento")?,
        numero: f.try_get("numero")?,
        prefijo: f.try_get("prefijo")?,
        consecutivo: f.try_get("consecutivo")?,
        cufe: f.try_get("cufe")?,
        estado: EstadoDocumento::desde_bd(f.try_get("estado")?)?,
        emitido_en: f.try_get("emitido_en")?,
        moneda: f.try_get("moneda")?,
        valor_bruto: f.try_get("valor_bruto")?,
        base_imponible: f.try_get("base_imponible")?,
        valor_impuestos: f.try_get("valor_impuestos")?,
        valor_total: f.try_get("valor_total")?,
        referencia_id: f.try_get("referencia_id")?,
        codigo_dian: f.try_get("codigo_dian")?,
        creado_en: f.try_get("creado_en")?,
        actualizado_en: f.try_get("actualizado_en")?,
    })
}

const COLUMNAS_DOCUMENTO: &str = "id, emisor_id, clase, tipo_documento, numero, prefijo, \
     consecutivo, cufe, estado, emitido_en, moneda, valor_bruto, base_imponible, \
     valor_impuestos, valor_total, referencia_id, codigo_dian, creado_en, actualizado_en";

impl Store {
    /// Emisor activo por NIT.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn emisor_por_nit(&self, nit: &str) -> Result<Option<Emisor>, ErrorStore> {
        let fila = sqlx::query(
            "SELECT id, nit, datos, ambiente, secretos_ref, activo
               FROM emisores WHERE nit = $1 AND activo",
        )
        .bind(nit)
        .fetch_optional(self.pool())
        .await?;
        emisor_desde(fila)
    }

    /// Emisor por identificador (activo o no).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn emisor_por_id(&self, id: Uuid) -> Result<Option<Emisor>, ErrorStore> {
        let fila = sqlx::query(
            "SELECT id, nit, datos, ambiente, secretos_ref, activo FROM emisores WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(self.pool())
        .await?;
        emisor_desde(fila)
    }

    /// Documento del emisor (nunca de otro: el alcance va en la consulta).
    ///
    /// `IS NOT DISTINCT FROM` equivale a `=` (`emisor_id` es `NOT NULL`),
    /// pero no puede usar un índice: queda la llave primaria. Con `=`, una
    /// sesión que preparó la consulta con la tabla vacía guardaba un plan
    /// por emisor y recorría todos sus documentos en cada lectura.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn documento(
        &self,
        emisor_id: Uuid,
        id: Uuid,
    ) -> Result<Option<DocumentoGuardado>, ErrorStore> {
        let sql = format!(
            "SELECT {COLUMNAS_DOCUMENTO} FROM documentos WHERE id = $1 AND emisor_id IS NOT DISTINCT FROM $2"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(emisor_id)
            .fetch_optional(self.pool())
            .await?
            .as_ref()
            .map(documento_desde)
            .transpose()
    }

    /// Documentos del emisor con un número dado (pruebas y conciliación).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn documentos_del_rango(
        &self,
        rango_id: Uuid,
    ) -> Result<Vec<DocumentoGuardado>, ErrorStore> {
        let sql = format!(
            "SELECT {COLUMNAS_DOCUMENTO} FROM documentos WHERE rango_id = $1 ORDER BY consecutivo"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(rango_id)
            .fetch_all(self.pool())
            .await?
            .iter()
            .map(documento_desde)
            .collect()
    }

    /// Artefacto de un documento.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn artefacto(
        &self,
        documento_id: Uuid,
        tipo: TipoArtefacto,
    ) -> Result<Option<Artefacto>, ErrorStore> {
        let fila = sqlx::query(
            "SELECT llave_objeto, sha256, tamano, tipo_contenido,
                    contenido IS NOT NULL AS en_base, subido_en IS NOT NULL AS subido
               FROM artefactos
              WHERE documento_id = $1 AND tipo = $2",
        )
        .bind(documento_id)
        .bind(tipo.as_str())
        .fetch_optional(self.pool())
        .await?;
        fila.map(|f| {
            Ok(Artefacto {
                llave_objeto: f.try_get("llave_objeto")?,
                sha256: f.try_get("sha256")?,
                tamano: f.try_get("tamano")?,
                tipo_contenido: f.try_get("tipo_contenido")?,
                en_base: f.try_get("en_base")?,
                subido: f.try_get("subido")?,
            })
        })
        .transpose()
    }

    /// Bytes de un artefacto que siguen en la base (`None` si nunca
    /// estuvieron o ya se liberaron tras subirse: leer del almacén). El
    /// llamador verifica el SHA-256.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn contenido_artefacto(
        &self,
        documento_id: Uuid,
        tipo: TipoArtefacto,
    ) -> Result<Option<Vec<u8>>, ErrorStore> {
        Ok(sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT contenido FROM artefactos WHERE documento_id = $1 AND tipo = $2",
        )
        .bind(documento_id)
        .bind(tipo.as_str())
        .fetch_optional(self.pool())
        .await?
        .flatten())
    }

    /// Cantidad de documentos por estado (métrica).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn conteo_por_estado(&self) -> Result<Vec<(EstadoDocumento, i64)>, ErrorStore> {
        let filas =
            sqlx::query("SELECT estado, count(*)::bigint AS n FROM documentos GROUP BY estado")
                .fetch_all(self.pool())
                .await?;
        filas
            .iter()
            .map(|f| {
                Ok((
                    EstadoDocumento::desde_bd(f.try_get("estado")?)?,
                    f.try_get("n")?,
                ))
            })
            .collect()
    }

    /// Eventos pendientes del outbox y antigüedad del más viejo, en segundos
    /// (métrica de atraso). Sin los retenidos por contingencia (se ven en
    /// `fe_contingencia_documentos`).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn resumen_outbox(&self) -> Result<(i64, f64), ErrorStore> {
        let f = sqlx::query(
            "SELECT count(*)::bigint AS n,
                    coalesce(extract(epoch FROM now() - min(creado_en)), 0)::float8 AS edad
               FROM outbox WHERE completado_en IS NULL AND fallido_en IS NULL
                AND disponible_en <> 'infinity'",
        )
        .fetch_one(self.pool())
        .await?;
        Ok((f.try_get("n")?, f.try_get("edad")?))
    }

    /// Registra un evento de auditoría en su propia transacción.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn auditar(&self, ev: &EventoAuditoria) -> Result<(), ErrorStore> {
        let mut tx = self.pool().begin().await?;
        auditoria::registrar(&mut tx, ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Cambia el estado de un documento de `de` a `a` (con el código DIAN, si
    /// hay) y lo audita en la misma transacción. Interfaz del worker.
    ///
    /// # Errors
    /// [`ErrorStore::TransicionInvalida`] si la transición no está permitida
    /// o el documento no está en `de`; [`ErrorStore::Bd`].
    pub async fn transicionar(
        &self,
        emisor_id: Uuid,
        documento_id: Uuid,
        de: EstadoDocumento,
        a: EstadoDocumento,
        codigo_dian: Option<&str>,
    ) -> Result<(), ErrorStore> {
        if !de.puede_pasar_a(a) {
            return Err(ErrorStore::TransicionInvalida { de, a });
        }
        let mut tx = self.pool().begin().await?;
        let n = sqlx::query(
            "UPDATE documentos SET estado = $4, codigo_dian = coalesce($5, codigo_dian)
              WHERE id = $1 AND emisor_id IS NOT DISTINCT FROM $2
                AND estado IS NOT DISTINCT FROM $3",
        )
        .bind(documento_id)
        .bind(emisor_id)
        .bind(de.as_str())
        .bind(a.as_str())
        .bind(codigo_dian)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n != 1 {
            return Err(ErrorStore::TransicionInvalida { de, a });
        }
        let mut ev = EventoAuditoria::nuevo(emisor_id, "documento.estado", Some(documento_id))
            .con("de", de.as_str())
            .con("a", a.as_str());
        if let Some(c) = codigo_dian {
            ev = ev.con("codigo_dian", c);
        }
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Borra las llaves de idempotencia vencidas; devuelve cuántas. La
    /// invoca un job periódico del worker (rol `fe_worker`, que solo tiene
    /// `DELETE` sobre esta tabla); una llave vencida y no purgada no hace
    /// daño: [`Store::iniciar_emision`] la reutiliza.
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn purgar_idempotencia(&self) -> Result<u64, ErrorStore> {
        Ok(
            sqlx::query("DELETE FROM idempotencia WHERE expira_en <= now()")
                .execute(self.pool())
                .await?
                .rows_affected(),
        )
    }

    /// Registra un acceso a un recurso de un documento (fuera de la cadena
    /// de auditoría: no bloquea su cabeza).
    ///
    /// # Errors
    /// [`ErrorStore::Bd`].
    pub async fn registrar_acceso(
        &self,
        emisor_id: Uuid,
        documento_id: Uuid,
        cliente: &str,
        recurso: &'static str,
    ) -> Result<(), ErrorStore> {
        sqlx::query(
            "INSERT INTO accesos (emisor_id, documento_id, cliente, recurso) VALUES ($1, $2, $3, $4)",
        )
        .bind(emisor_id)
        .bind(documento_id)
        .bind(cliente)
        .bind(recurso)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Correo del adquirente de un documento, descifrado, para la entrega
    /// (parte B). Solo funciona con el rol `fe_worker`: `fe_api` no tiene
    /// `SELECT` sobre las columnas cifradas. `None` si no tiene correo.
    ///
    /// # Errors
    /// [`ErrorStore::Pii`] si la versión de la llave no coincide o el valor
    /// fue alterado; [`ErrorStore::NoEncontrado`]; [`ErrorStore::Bd`].
    pub async fn correo_adquirente(
        &self,
        documento_id: Uuid,
        pii: &ClavePii,
    ) -> Result<Option<SecretString>, ErrorStore> {
        let f = sqlx::query(
            "SELECT a.emisor_id, a.identificacion_hmac, a.correo_cifrado, a.clave_version
               FROM documentos d JOIN adquirentes a ON a.id = d.adquirente_id
              WHERE d.id = $1",
        )
        .bind(documento_id)
        .fetch_optional(self.pool())
        .await?
        .ok_or(ErrorStore::NoEncontrado)?;
        let Some(cifrado) = f.try_get::<Option<Vec<u8>>, _>("correo_cifrado")? else {
            return Ok(None);
        };
        if f.try_get::<i16, _>("clave_version")? != pii.version() {
            // Rotación de la llave de PII: pendiente (ver `pii`).
            return Err(ErrorStore::Pii("versión de la llave de PII distinta"));
        }
        let huella: [u8; 32] = f
            .try_get::<Vec<u8>, _>("identificacion_hmac")?
            .try_into()
            .map_err(|_| ErrorStore::DatoInvalido("huella"))?;
        pii.descifrar(f.try_get("emisor_id")?, &huella, "correo", &cifrado)
            .map(Some)
    }

    /// Alta de emisor sin auditoría ni comprobaciones (pruebas; el operador
    /// usa [`Store::crear_emisor`]). **Administrativa**: requiere un pool del rol
    /// migrador (los roles `fe_api`/`fe_worker` no tienen `INSERT` sobre `emisores`).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_emisor(&self, e: &NuevoEmisor) -> Result<Uuid, ErrorStore> {
        insertar_emisor(&mut *self.pool().acquire().await?, e).await
    }

    /// Alta de rango sin auditoría ni comprobaciones (pruebas; el operador
    /// usa [`Store::crear_rango`]). **Administrativa** (rol migrador).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn registrar_rango(&self, r: &NuevoRango) -> Result<Uuid, ErrorStore> {
        insertar_rango(&mut *self.pool().acquire().await?, r, r.desde).await
    }
}

pub(crate) async fn insertar_emisor(
    conn: &mut sqlx::PgConnection,
    e: &NuevoEmisor,
) -> Result<Uuid, ErrorStore> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO emisores (id, nit, datos, ambiente, secretos_ref) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(&e.nit)
    .bind(sqlx::types::Json(&e.datos))
    .bind(e.ambiente)
    .bind(&e.secretos_ref)
    .execute(conn)
    .await?;
    Ok(id)
}

pub(crate) async fn insertar_rango(
    conn: &mut sqlx::PgConnection,
    r: &NuevoRango,
    siguiente: i64,
) -> Result<Uuid, ErrorStore> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO rangos_numeracion (id, emisor_id, clase, prefijo, resolucion, desde,
            hasta, siguiente, vigencia_desde, vigencia_hasta, clave_tecnica_ref, contingencia)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(r.emisor_id)
    .bind(r.clase.as_str())
    .bind(&r.prefijo)
    .bind(r.resolucion.as_deref())
    .bind(r.desde)
    .bind(r.hasta)
    .bind(siguiente)
    .bind(r.vigencia_desde)
    .bind(r.vigencia_hasta)
    .bind(r.clave_tecnica_ref.as_deref())
    .bind(r.contingencia)
    .execute(conn)
    .await?;
    Ok(id)
}

pub(crate) fn emisor_desde(
    fila: Option<sqlx::postgres::PgRow>,
) -> Result<Option<Emisor>, ErrorStore> {
    fila.map(|f| {
        Ok(Emisor {
            id: f.try_get("id")?,
            nit: f.try_get("nit")?,
            datos: f
                .try_get::<sqlx::types::Json<serde_json::Value>, _>("datos")?
                .0,
            ambiente: f.try_get("ambiente")?,
            secretos_ref: f.try_get("secretos_ref")?,
            activo: f.try_get("activo")?,
        })
    })
    .transpose()
}
