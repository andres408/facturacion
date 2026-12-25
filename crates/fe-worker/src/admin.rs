//! Subcomandos del operador (mismo binario y mismas credenciales del rol
//! `fe_worker`, sin abrir el puerto HTTP ni procesar el outbox):
//!
//! - `fe-worker fallidos [limite]`: lista los eventos fallidos (id, evento,
//!   intentos, código del último error y fecha). Sin datos del documento.
//! - `fe-worker reencolar <id>`: reencola un evento fallido tras corregir
//!   la causa (`intentos = 0`, disponible ya). Queda en la auditoría
//!   encadenada como `outbox.reencolado`, con el operador
//!   (`FE_OPERADOR`, por defecto `cli`) y el último error.
//! - `fe-worker auditoria`: recalcula la cadena de auditoría de todos los
//!   emisores y falla si alguna está alterada (p. ej. tras restaurar un
//!   respaldo).
//!
//! En el compose: `docker compose exec fe-worker /usr/local/bin/servicio
//! reencolar 123`.

use fe_store::outbox::EventoFallido;
use fe_store::{ErrorStore, Store};

fn linea(e: &EventoFallido) -> String {
    let fecha = e
        .fallido_en
        .and_then(|f| {
            f.to_offset(fe_domain::OFFSET_COLOMBIA)
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default();
    format!(
        "{}\t{}\t{}\t{}\t{}",
        e.id,
        e.evento.as_str(),
        e.intentos,
        e.ultimo_error.as_deref().unwrap_or("-"),
        fecha
    )
}

/// Lista los fallidos (texto tabulado).
///
/// # Errors
/// Mensaje sin datos.
pub async fn fallidos(store: &Store, limite: i64) -> Result<String, String> {
    let v = store
        .listar_fallidos(limite)
        .await
        .map_err(|e| format!("no se pudieron listar los fallidos: {e}"))?;
    let mut s = String::from("id\tevento\tintentos\tultimo_error\tfallido_en\n");
    for e in &v {
        s.push_str(&linea(e));
        s.push('\n');
    }
    Ok(s)
}

/// Verifica la cadena de auditoría de cada emisor.
///
/// # Errors
/// Mensaje sin datos personales, con el emisor y la secuencia que falla.
pub async fn auditoria(store: &Store) -> Result<String, String> {
    let emisores: Vec<uuid::Uuid> =
        fe_store::sqlx::query_scalar("SELECT id FROM emisores ORDER BY id")
            .fetch_all(store.pool())
            .await
            .map_err(|e| format!("no se pudieron listar los emisores: {e}"))?;
    let mut s = String::from("emisor\teventos\n");
    for id in emisores {
        let r = fe_store::auditoria::verificar_cadena(store.pool(), id)
            .await
            .map_err(|e| format!("emisor {id}: {e}"))?;
        s.push_str(&format!("{id}\t{}\n", r.eventos));
    }
    Ok(s)
}

/// Reencola el evento `id`.
///
/// # Errors
/// Mensaje sin datos (no existe o no está fallido; ya hay otro pendiente).
pub async fn reencolar(store: &Store, id: i64, operador: &str) -> Result<String, String> {
    match store.reencolar_outbox(id, operador).await {
        Ok(e) => {
            tracing::warn!(
                outbox_id = id,
                evento = e.evento.as_str(),
                codigo = e.ultimo_error.as_deref().unwrap_or("-"),
                "evento fallido reencolado por el operador"
            );
            Ok(format!("reencolado: {}", linea(&e)))
        }
        Err(ErrorStore::NoEncontrado) => Err(format!("el evento {id} no existe o no está fallido")),
        Err(ErrorStore::Duplicado(_)) => Err(format!(
            "el documento del evento {id} ya tiene un evento pendiente del mismo tipo"
        )),
        Err(e) => Err(format!("no se pudo reencolar: {e}")),
    }
}
