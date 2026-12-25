//! Administración de emisores y rangos de numeración (rol `fe_migrador`; los
//! roles `fe_api` y `fe_worker` solo los leen). La usa `fe-api admin`.
//!
//! Cada cambio va en una transacción con su evento de auditoría y con la fila
//! del emisor bloqueada, así dos altas simultáneas no se cruzan. La base ya
//! impide retroceder `siguiente` y cambiar los datos de una resolución; aquí
//! se agrega lo que no puede ver una sola fila:
//!
//! - **Rangos que se cruzan.** El número completo (`prefijo + consecutivo`) es
//!   único por emisor, también entre facturas y notas. Con dos rangos cruzados
//!   la emisión se quedaría detenida al llegar al primer número repetido. De un
//!   rango activo cuentan todos sus números; de uno inactivo, solo los usados
//!   (la DIAN puede volver a habilitar los que sobraron de una resolución).
//! - **Paso a producción**, solo sin rangos activos ni envíos pendientes: los
//!   documentos de pruebas no pueden terminar en el ambiente equivocado.

use sqlx::{PgConnection, Row as _};
use time::Date;
use uuid::Uuid;

use crate::Store;
use crate::auditoria::{self, EventoAuditoria};
use crate::consultas::{emisor_desde, insertar_emisor, insertar_rango};
use crate::error::ErrorStore;
use crate::modelo::{ClaseDocumento, Emisor, NuevoEmisor, NuevoRango};

/// Error de una operación administrativa.
#[derive(Debug, thiserror::Error)]
pub enum ErrorAdmin {
    /// La operación no se permite; el texto dice por qué y qué hacer.
    #[error("{0}")]
    Rechazado(String),
    /// Error de persistencia.
    #[error(transparent)]
    Store(#[from] ErrorStore),
}

impl From<sqlx::Error> for ErrorAdmin {
    fn from(e: sqlx::Error) -> Self {
        Self::Store(e.into())
    }
}

fn rechazar<T>(m: impl Into<String>) -> Result<T, ErrorAdmin> {
    Err(ErrorAdmin::Rechazado(m.into()))
}

/// Rango registrado.
#[derive(Debug, Clone)]
pub struct RangoRegistrado {
    /// Identificador.
    pub id: Uuid,
    /// NIT del emisor.
    pub nit: String,
    /// Datos del alta.
    pub datos: NuevoRango,
    /// Próximo consecutivo libre (`hasta + 1`: agotado).
    pub siguiente: i64,
    /// Activo.
    pub activo: bool,
}

const COLUMNAS_RANGO: &str = "SELECT r.id, e.nit, r.emisor_id, r.clase, r.prefijo, r.resolucion,
        r.desde, r.hasta, r.siguiente, r.vigencia_desde, r.vigencia_hasta, r.clave_tecnica_ref,
        r.contingencia, r.activo
   FROM rangos_numeracion r JOIN emisores e ON e.id = r.emisor_id";

fn rango_desde(f: &sqlx::postgres::PgRow) -> Result<RangoRegistrado, ErrorStore> {
    Ok(RangoRegistrado {
        id: f.try_get("id")?,
        nit: f.try_get("nit")?,
        siguiente: f.try_get("siguiente")?,
        activo: f.try_get("activo")?,
        datos: NuevoRango {
            emisor_id: f.try_get("emisor_id")?,
            clase: ClaseDocumento::desde_bd(f.try_get("clase")?)?,
            prefijo: f.try_get("prefijo")?,
            resolucion: f.try_get("resolucion")?,
            desde: f.try_get("desde")?,
            hasta: f.try_get("hasta")?,
            vigencia_desde: f.try_get("vigencia_desde")?,
            vigencia_hasta: f.try_get("vigencia_hasta")?,
            clave_tecnica_ref: f.try_get("clave_tecnica_ref")?,
            contingencia: f.try_get("contingencia")?,
        },
    })
}

/// Números `prefijo{desde}` a `prefijo{hasta}` (vacío si `hasta < desde`).
struct Tramo<'a> {
    prefijo: &'a str,
    desde: i128,
    hasta: i128,
}

/// Primer número que comparten dos tramos. Compara el texto completo: `A1` +
/// `23` y `A` + `123` son el mismo número.
fn cruce(x: &Tramo<'_>, y: &Tramo<'_>) -> Option<String> {
    let (a, b) = if x.prefijo.len() <= y.prefijo.len() {
        (x, y)
    } else {
        (y, x)
    };
    let extra = b.prefijo.strip_prefix(a.prefijo)?;
    let comun = |desde: i128, hasta: i128| {
        let primero = desde.max(a.desde);
        (primero <= hasta.min(a.hasta)).then(|| format!("{}{primero}", a.prefijo))
    };
    if extra.is_empty() {
        return comun(b.desde, b.hasta);
    }
    // Un consecutivo no empieza por cero.
    if extra.starts_with('0') || !extra.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let extra: i128 = extra.parse().ok()?;
    (0..19).find_map(|cifras| {
        let menor = 10_i128.pow(cifras); // consecutivos de b con cifras + 1 dígitos
        let (desde, hasta) = (b.desde.max(menor), b.hasta.min(menor * 10 - 1));
        let base = extra * menor * 10;
        (desde <= hasta)
            .then(|| comun(base + desde, base + hasta))
            .flatten()
    })
}

/// Emisor con su fila bloqueada. `NO KEY UPDATE`: no detiene la emisión.
async fn bloquear_emisor(tx: &mut PgConnection, nit: &str) -> Result<Emisor, ErrorAdmin> {
    let fila = sqlx::query(
        "SELECT id, nit, datos, ambiente, secretos_ref, activo
           FROM emisores WHERE nit = $1 FOR NO KEY UPDATE",
    )
    .bind(nit)
    .fetch_optional(tx)
    .await?;
    match emisor_desde(fila)? {
        Some(e) => Ok(e),
        None => rechazar(format!("no hay un emisor con NIT {nit}")),
    }
}

/// Rango con su emisor y su fila bloqueados (en ese orden, como las altas).
async fn bloquear_rango(tx: &mut PgConnection, id: Uuid) -> Result<RangoRegistrado, ErrorAdmin> {
    sqlx::query(
        "SELECT 1 FROM emisores WHERE id = (SELECT emisor_id FROM rangos_numeracion WHERE id = $1)
            FOR NO KEY UPDATE",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let fila = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{COLUMNAS_RANGO} WHERE r.id = $1 FOR UPDATE OF r"
    )))
    .bind(id)
    .fetch_optional(tx)
    .await?;
    match fila {
        Some(f) => Ok(rango_desde(&f)?),
        None => rechazar(format!("no hay un rango con id {id}")),
    }
}

/// Exige que los números libres de `r` (desde `siguiente`) no estén en otro
/// rango del emisor.
async fn exigir_sin_cruce(
    tx: &mut PgConnection,
    r: &NuevoRango,
    siguiente: i64,
    propio: Option<Uuid>,
) -> Result<(), ErrorAdmin> {
    let nuevo = Tramo {
        prefijo: &r.prefijo,
        desde: siguiente.into(),
        hasta: r.hasta.into(),
    };
    let filas = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{COLUMNAS_RANGO} WHERE r.emisor_id = $1 ORDER BY r.creado_en, r.id"
    )))
    .bind(r.emisor_id)
    .fetch_all(tx)
    .await?;
    for f in &filas {
        let otro = rango_desde(f)?;
        if Some(otro.id) == propio {
            continue;
        }
        let tramo = Tramo {
            prefijo: &otro.datos.prefijo,
            desde: otro.datos.desde.into(),
            hasta: if otro.activo {
                otro.datos.hasta.into()
            } else {
                i128::from(otro.siguiente) - 1
            },
        };
        if let Some(numero) = cruce(&nuevo, &tramo) {
            return rechazar(format!(
                "el número {numero} ya está en el rango {} ({}, {}): {}",
                otro.id,
                otro.datos.clase,
                if otro.activo { "activo" } else { "inactivo" },
                if otro.activo {
                    "desactívelo antes si este lo reemplaza"
                } else {
                    "ya se usó; empiece después con --siguiente"
                }
            ));
        }
    }
    Ok(())
}

async fn contingencia_abierta(tx: &mut PgConnection, emisor_id: Uuid) -> Result<bool, ErrorAdmin> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM periodos_contingencia
                         WHERE emisor_id = $1 AND restablecido_en IS NULL)",
    )
    .bind(emisor_id)
    .fetch_one(tx)
    .await?)
}

/// Series de numeración que necesitan una resolución nueva. Una serie son los
/// rangos activos de un emisor activo con la misma clase y prefijo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangosPorRenovar {
    /// Con el 80 % o más de los números usados.
    pub por_agotarse: i64,
    /// Cuya última vigencia termina en menos de 30 días (o ya terminó).
    pub por_vencer: i64,
}

/// Identificador corto del operador para la auditoría.
fn operador(o: &str) -> String {
    o.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(64)
        .collect()
}

impl Store {
    /// Emisores registrados, por NIT.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn listar_emisores(&self) -> Result<Vec<Emisor>, ErrorStore> {
        sqlx::query(
            "SELECT id, nit, datos, ambiente, secretos_ref, activo FROM emisores ORDER BY nit",
        )
        .fetch_all(self.pool())
        .await?
        .into_iter()
        .filter_map(|f| emisor_desde(Some(f)).transpose())
        .collect()
    }

    /// Alta de emisor con auditoría.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado si el NIT ya existe.
    pub async fn crear_emisor(&self, e: &NuevoEmisor, quien: &str) -> Result<Uuid, ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let id = match insertar_emisor(&mut tx, e).await {
            Err(ErrorStore::Duplicado(_)) => {
                return rechazar(format!("ya hay un emisor con NIT {}", e.nit));
            }
            r => r?,
        };
        let ev = EventoAuditoria::nuevo(id, "emisor.creado", Some(id))
            .con("nit", &e.nit)
            .con("ambiente", e.ambiente.to_string())
            .con("secretos_ref", &e.secretos_ref)
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Cambia los datos del RUT, la referencia de secretos o ambos. Vale para
    /// lo que se emita después; lo emitido no cambia.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado si no hay nada que cambiar.
    pub async fn actualizar_emisor(
        &self,
        nit: &str,
        datos: Option<&serde_json::Value>,
        secretos_ref: Option<&str>,
        quien: &str,
    ) -> Result<(), ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let e = bloquear_emisor(&mut tx, nit).await?;
        let datos_n = datos.unwrap_or(&e.datos);
        let ref_n = secretos_ref.unwrap_or(&e.secretos_ref);
        // Solo los nombres de los campos: los valores no van a la auditoría.
        let mut cambios: Vec<&str> = Vec::new();
        if let (Some(antes), Some(ahora)) = (e.datos.as_object(), datos_n.as_object()) {
            cambios.extend(
                antes
                    .keys()
                    .chain(ahora.keys().filter(|k| !antes.contains_key(*k)))
                    .filter(|k| antes.get(*k) != ahora.get(*k))
                    .map(String::as_str),
            );
        }
        if ref_n != e.secretos_ref {
            cambios.push("secretos_ref");
        }
        if cambios.is_empty() {
            return rechazar("los datos ya son esos: no hay nada que cambiar");
        }
        sqlx::query("UPDATE emisores SET datos = $2, secretos_ref = $3 WHERE id = $1")
            .bind(e.id)
            .bind(sqlx::types::Json(datos_n))
            .bind(ref_n)
            .execute(&mut *tx)
            .await?;
        let ev = EventoAuditoria::nuevo(e.id, "emisor.actualizado", Some(e.id))
            .con("campos", cambios.join(","))
            .con("secretos_ref", ref_n)
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Activa o desactiva un emisor. Desactivado, la API lo rechaza (también
    /// las consultas); lo ya emitido se sigue enviando a la DIAN.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado al desactivar con una contingencia abierta.
    pub async fn activar_emisor(
        &self,
        nit: &str,
        activo: bool,
        quien: &str,
    ) -> Result<(), ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let e = bloquear_emisor(&mut tx, nit).await?;
        if e.activo == activo {
            return rechazar("el emisor ya está en ese estado");
        }
        // Inactivo no podría restablecerla, y corre el plazo legal de 48 h.
        if !activo && contingencia_abierta(&mut tx, e.id).await? {
            return rechazar("tiene una contingencia abierta: restablézcala antes");
        }
        sqlx::query("UPDATE emisores SET activo = $2 WHERE id = $1")
            .bind(e.id)
            .bind(activo)
            .execute(&mut *tx)
            .await?;
        let tipo = if activo {
            "emisor.activado"
        } else {
            "emisor.desactivado"
        };
        let ev = EventoAuditoria::nuevo(e.id, tipo, Some(e.id)).con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Pasa un emisor de pruebas a producción (sin vuelta atrás).
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado con rangos activos, contingencia abierta o
    /// envíos pendientes.
    pub async fn pasar_a_produccion(&self, nit: &str, quien: &str) -> Result<(), ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let e = bloquear_emisor(&mut tx, nit).await?;
        if e.ambiente == 1 {
            return rechazar("el emisor ya está en producción");
        }
        // Espera a las emisiones en curso: tienen su rango bloqueado.
        let rangos = sqlx::query(
            "SELECT id FROM rangos_numeracion WHERE emisor_id = $1 AND activo FOR UPDATE",
        )
        .bind(e.id)
        .fetch_all(&mut *tx)
        .await?;
        if !rangos.is_empty() {
            return rechazar(format!(
                "tiene {} rango(s) activo(s): desactive los de pruebas antes",
                rangos.len()
            ));
        }
        if contingencia_abierta(&mut tx, e.id).await? {
            return rechazar("tiene una contingencia abierta: restablézcala antes");
        }
        let pendientes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbox
              WHERE emisor_id = $1 AND completado_en IS NULL AND fallido_en IS NULL",
        )
        .bind(e.id)
        .fetch_one(&mut *tx)
        .await?;
        if pendientes > 0 {
            return rechazar(format!(
                "tiene {pendientes} envío(s) de pruebas pendiente(s): espere a que terminen"
            ));
        }
        sqlx::query("UPDATE emisores SET ambiente = 1, produccion_desde = now() WHERE id = $1")
            .bind(e.id)
            .execute(&mut *tx)
            .await?;
        let ev = EventoAuditoria::nuevo(e.id, "emisor.produccion", Some(e.id))
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Rangos registrados, de un emisor o de todos.
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn listar_rangos(
        &self,
        nit: Option<&str>,
    ) -> Result<Vec<RangoRegistrado>, ErrorStore> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "{COLUMNAS_RANGO} WHERE $1::text IS NULL OR e.nit = $1
              ORDER BY e.nit, r.activo DESC, r.clase, r.prefijo, r.desde"
        )))
        .bind(nit)
        .fetch_all(self.pool())
        .await?
        .iter()
        .map(rango_desde)
        .collect()
    }

    /// Series por renovar en `hoy` (para las métricas del worker).
    ///
    /// # Errors
    /// [`ErrorStore`].
    pub async fn rangos_por_renovar(&self, hoy: Date) -> Result<RangosPorRenovar, ErrorStore> {
        let (por_agotarse, por_vencer) = sqlx::query_as(
            "WITH series AS (
               SELECT coalesce(sum(r.hasta - r.desde + 1) FILTER (WHERE util.si), 0) AS total,
                      coalesce(sum(r.hasta - r.siguiente + 1) FILTER (WHERE util.si), 0) AS libres,
                      max(r.vigencia_hasta) FILTER (WHERE r.siguiente <= r.hasta) AS fin
                 FROM rangos_numeracion r JOIN emisores e ON e.id = r.emisor_id,
                      LATERAL (SELECT r.siguiente <= r.hasta AND r.vigencia_hasta >= $1 AS si) util
                WHERE e.activo AND r.activo
                GROUP BY r.emisor_id, r.clase, r.contingencia, r.prefijo)
             SELECT count(*) FILTER (WHERE libres * 5 <= total AND (fin IS NULL OR fin >= $1)),
                    count(*) FILTER (WHERE fin < $1 + 30)
               FROM series",
        )
        .bind(hoy)
        .fetch_one(self.pool())
        .await?;
        Ok(RangosPorRenovar {
            por_agotarse,
            por_vencer,
        })
    }

    /// Alta de rango con auditoría para el emisor `nit` (`r.emisor_id` se
    /// ignora). `siguiente`: primer número por usar, si los anteriores ya se
    /// usaron en otro sistema.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado si es incoherente, ya venció (`hoy`) o se
    /// cruza con otro.
    pub async fn crear_rango(
        &self,
        nit: &str,
        r: &NuevoRango,
        siguiente: Option<i64>,
        hoy: Date,
        quien: &str,
    ) -> Result<Uuid, ErrorAdmin> {
        let siguiente = siguiente.unwrap_or(r.desde);
        if r.desde < 1 || r.hasta < r.desde {
            return rechazar("el rango debe empezar en 1 o más y terminar después");
        }
        if !(r.desde..=r.hasta).contains(&siguiente) {
            return rechazar("el siguiente número debe estar dentro del rango");
        }
        if r.vigencia_hasta < r.vigencia_desde {
            return rechazar("la vigencia termina antes de empezar");
        }
        if r.vigencia_hasta < hoy {
            return rechazar("la vigencia ya terminó");
        }
        let factura = r.clase == ClaseDocumento::Factura;
        if factura != r.resolucion.is_some() {
            return rechazar("la resolución es obligatoria en facturas y no va en notas");
        }
        if r.contingencia && !factura {
            return rechazar("solo hay contingencia para facturas");
        }
        if (factura && !r.contingencia) != r.clave_tecnica_ref.is_some() {
            return rechazar(
                "la clave técnica es obligatoria en facturas y no va en notas ni en contingencia",
            );
        }
        let mut tx = self.pool().begin().await?;
        let e = bloquear_emisor(&mut tx, nit).await?;
        let r = NuevoRango {
            emisor_id: e.id,
            ..r.clone()
        };
        exigir_sin_cruce(&mut tx, &r, siguiente, None).await?;
        let id = match insertar_rango(&mut tx, &r, siguiente).await {
            Err(ErrorStore::Duplicado(_)) => {
                return rechazar(
                    "ya hay un rango igual (clase, prefijo, inicio y resolución): \
                     reactívelo, o elimínelo si nunca se usó",
                );
            }
            x => x?,
        };
        let ev = EventoAuditoria::nuevo(e.id, "rango.creado", Some(id))
            .con("clase", r.clase.as_str())
            .con("prefijo", &r.prefijo)
            .con("resolucion", r.resolucion.as_deref().unwrap_or("-"))
            .con("desde", r.desde.to_string())
            .con("hasta", r.hasta.to_string())
            .con("siguiente", siguiente.to_string())
            .con("vigencia_desde", r.vigencia_desde.to_string())
            .con("vigencia_hasta", r.vigencia_hasta.to_string())
            .con("contingencia", r.contingencia.to_string())
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Activa o desactiva un rango.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado al activar uno que se cruza con otro.
    pub async fn activar_rango(
        &self,
        id: Uuid,
        activo: bool,
        quien: &str,
    ) -> Result<(), ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let r = bloquear_rango(&mut tx, id).await?;
        if r.activo == activo {
            return rechazar("el rango ya está en ese estado");
        }
        if activo {
            let de_pruebas: bool = sqlx::query_scalar(
                "SELECT r.clase = 'factura' AND coalesce(r.creado_en < e.produccion_desde, false)
                   FROM rangos_numeracion r JOIN emisores e ON e.id = r.emisor_id WHERE r.id = $1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if de_pruebas {
                return rechazar("es un rango de pruebas y el emisor ya está en producción");
            }
            exigir_sin_cruce(&mut tx, &r.datos, r.siguiente, Some(id)).await?;
        }
        sqlx::query("UPDATE rangos_numeracion SET activo = $2 WHERE id = $1")
            .bind(id)
            .bind(activo)
            .execute(&mut *tx)
            .await?;
        let tipo = if activo {
            "rango.activado"
        } else {
            "rango.desactivado"
        };
        let ev = EventoAuditoria::nuevo(r.datos.emisor_id, tipo, Some(id))
            .con("siguiente", r.siguiente.to_string())
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Elimina un rango que nunca dio un número (alta con un dato errado). El
    /// alta y la eliminación quedan en la auditoría.
    ///
    /// # Errors
    /// [`ErrorAdmin`]; rechazado si ya se usó o se adelantó.
    pub async fn eliminar_rango(&self, id: Uuid, quien: &str) -> Result<(), ErrorAdmin> {
        let mut tx = self.pool().begin().await?;
        let r = bloquear_rango(&mut tx, id).await?;
        // Adelantado sin documentos: tras restaurar un respaldo hay números
        // usados que la base no tiene.
        let inicial: Option<i64> = sqlx::query_scalar(
            "SELECT (evento::jsonb -> 'datos' ->> 'siguiente')::bigint FROM auditoria
              WHERE emisor_id = $1 AND tipo = 'rango.creado' AND entidad_id = $2",
        )
        .bind(r.datos.emisor_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let con_documentos: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM documentos WHERE rango_id = $1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        if con_documentos || r.siguiente != inicial.unwrap_or(r.datos.desde) {
            return rechazar("el rango ya se usó: solo se puede desactivar");
        }
        sqlx::query("DELETE FROM rangos_numeracion WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let ev = EventoAuditoria::nuevo(r.datos.emisor_id, "rango.eliminado", Some(id))
            .con("operador", operador(quien));
        auditoria::registrar(&mut tx, &ev).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(a: (&str, i128, i128), b: (&str, i128, i128)) -> Option<String> {
        let t = |(prefijo, desde, hasta)| Tramo {
            prefijo,
            desde,
            hasta,
        };
        let r = cruce(&t(a), &t(b));
        assert_eq!(r, cruce(&t(b), &t(a)), "debe ser simétrico");
        r
    }

    #[test]
    fn cruces_por_numero_completo() {
        assert_eq!(c(("FE", 1, 100), ("FE", 100, 200)), Some("FE100".into()));
        assert_eq!(c(("FE", 1, 100), ("FE", 101, 200)), None);
        assert_eq!(c(("FE", 1, 100), ("NC", 1, 100)), None);
        assert_eq!(c(("FE", 1, 0), ("FE", 1, 100)), None);
        // A1 + 23 = A + 123.
        assert_eq!(c(("A1", 23, 23), ("A", 100, 200)), Some("A123".into()));
        assert_eq!(c(("A1", 1, 9), ("A", 20, 99)), None);
        assert_eq!(c(("A1", 1, 5000), ("A", 1100, 1100)), Some("A1100".into()));
        // Sin prefijo y con prefijo numérico.
        assert_eq!(c(("", 1, 999), ("9", 1, 9)), Some("91".into()));
        // Un consecutivo no empieza por cero; las letras no son números.
        assert_eq!(c(("A0", 1, 99), ("A", 1, 999)), None);
        assert_eq!(c(("AB", 1, 99), ("A", 1, 999)), None);
        assert_eq!(
            c(
                ("A9", 1, i64::MAX.into()),
                ("A", i64::MAX.into(), i64::MAX.into())
            ),
            Some(format!("A{}", i64::MAX))
        );
    }

    #[test]
    fn operador_sin_caracteres_raros() {
        assert_eq!(operador("ana.p\n\"x\""), "ana.px");
    }
}
