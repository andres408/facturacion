//! Subida diferida del XML firmado (migración `20261224000001_xml_en_base`):
//! la emisión deja el XML en la base y el worker lo sube a MinIO después.
//!
//! - MinIO caído al emitir: 201; la subida falla, se reintenta y se hace
//!   cuando el almacén vuelve; luego se liberan los bytes de la base.
//! - Doble subida idempotente (objeto ya subido con el mismo contenido, o
//!   confirmar dos veces).
//! - Otro contenido en la llave del almacén: error, no se confirma.
//! - WORM en la base: el worker no puede cambiar los bytes ni liberarlos
//!   antes de subir.
//! - De punta a punta: el worker sube, envía a la DIAN y libera.
//!
//! Requiere el Postgres efímero de `scripts/ci-local.sh` (paso `postgres`);
//! sin él las pruebas se omiten (o fallan con `FE_PG_PRUEBAS_EXIGIR=1`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod comun;

use std::sync::Arc;
use std::time::Duration;

use comun::*;
use fe_store::EstadoDocumento;
use fe_store::almacen::{AlmacenObjetos, ErrorAlmacen, Futuro};
use fe_worker::metricas::Metricas;
use fe_worker::procesar::Fallas;
use fe_worker::subidas::{ParametrosSubida, conciliar, subir_lote};
use uuid::Uuid;

/// MinIO caído.
struct AlmacenCaido;

impl AlmacenObjetos for AlmacenCaido {
    fn guardar<'a>(
        &'a self,
        _: &'a str,
        _: Vec<u8>,
        _: &'a str,
    ) -> Futuro<'a, Result<(), ErrorAlmacen>> {
        Box::pin(async { Err(ErrorAlmacen::NoDisponible("prueba".into())) })
    }
    fn leer<'a>(&'a self, _: &'a str) -> Futuro<'a, Result<Vec<u8>, ErrorAlmacen>> {
        Box::pin(async { Err(ErrorAlmacen::NoDisponible("prueba".into())) })
    }
}

/// Estado de la subida del XML firmado de `id`.
#[derive(Debug)]
struct Fila {
    llave: String,
    sha: Vec<u8>,
    subido: bool,
    en_base: bool,
    intentos: i32,
    error: Option<String>,
    subido_en: Option<time::OffsetDateTime>,
}

async fn fila(en: &Entorno, id: Uuid) -> Fila {
    let (llave, sha, subido, en_base, intentos, error, subido_en): (
        String,
        Vec<u8>,
        bool,
        bool,
        i32,
        Option<String>,
        Option<time::OffsetDateTime>,
    ) = fe_store::sqlx::query_as(
        "SELECT llave_objeto, sha256, subido_en IS NOT NULL, contenido IS NOT NULL,
                subida_intentos, subida_ultimo_error, subido_en
           FROM artefactos WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .fetch_one(en.store().pool())
    .await
    .unwrap();
    Fila {
        llave,
        sha,
        subido,
        en_base,
        intentos,
        error,
        subido_en,
    }
}

/// Lease vencido: el siguiente lote lo vuelve a tomar enseguida.
async fn vencer_subida(en: &Entorno, id: Uuid) {
    en.admin_sql(
        "UPDATE fe.artefactos SET subida_reclamada_hasta = now() - interval '1 second'
          WHERE documento_id = $1",
        id,
    )
    .await;
}

fn sha256(d: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
        .as_ref()
        .to_vec()
}

fn params() -> ParametrosSubida {
    Entorno::parametros_subida()
}

#[tokio::test]
async fn minio_caido_al_emitir_201_y_la_subida_se_hace_despues() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-caido", "100.00", false).await;
    let f = fila(&en, id).await;
    assert!(!f.subido && f.en_base, "pendiente, con sus bytes: {f:?}");
    assert_eq!(en.almacen.cantidad(), 0, "la emisión no tocó el almacén");

    // Primer intento con MinIO caído: no se confirma, queda el error.
    let caido: Arc<dyn AlmacenObjetos> = Arc::new(AlmacenCaido);
    let m = Metricas::default();
    let p = ParametrosSubida {
        espera_error: Duration::from_secs(30),
        ..params()
    };
    assert_eq!(subir_lote(en.store(), &caido, &m, &p).await.unwrap(), 1);
    let f = fila(&en, id).await;
    assert!(!f.subido && f.en_base);
    assert_eq!(f.intentos, 1);
    assert_eq!(f.error.as_deref(), Some("error"));
    assert_eq!(m.conteo_subidas("error"), 1);
    // En espera: el siguiente lote no lo toma antes de tiempo.
    assert_eq!(subir_lote(en.store(), &caido, &m, &p).await.unwrap(), 0);
    // Conciliación: pendiente; atrasado con un umbral de 0.
    assert!(
        conciliar(
            en.store(),
            &m,
            &ParametrosSubida {
                atraso: Duration::ZERO,
                ..p.clone()
            }
        )
        .await
    );
    let t = m.texto(None, None);
    assert!(t.contains("fe_artefactos_pendientes_subir 1"), "{t}");
    assert!(t.contains("fe_artefactos_subida_atrasados 1"), "{t}");

    // MinIO de vuelta: se sube, coincide con el SHA-256 y se liberan los
    // bytes de la base.
    vencer_subida(&en, id).await;
    let almacen: Arc<dyn AlmacenObjetos> = en.almacen.clone();
    assert_eq!(subir_lote(en.store(), &almacen, &m, &p).await.unwrap(), 1);
    let f = fila(&en, id).await;
    assert!(f.subido && !f.en_base, "{f:?}");
    assert_eq!(f.error, None);
    let guardado = en.almacen.leer(&f.llave).await.unwrap();
    assert_eq!(sha256(&guardado), f.sha);
    assert!(conciliar(en.store(), &m, &p).await);
    assert!(
        m.texto(None, None)
            .contains("fe_artefactos_pendientes_subir 0")
    );

    // La descarga ahora sale del almacén.
    let r = en.get(&format!("/v1/documentos/{id}/xml")).await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(sha256(&r.cuerpo), f.sha);
}

#[tokio::test]
async fn doble_subida_es_idempotente() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-doble", "100.00", false).await;
    // Un intento anterior subió y murió antes de confirmar: el objeto ya
    // está con el mismo contenido.
    let xml = en.get(&format!("/v1/documentos/{id}/xml")).await.cuerpo;
    let f = fila(&en, id).await;
    en.almacen
        .guardar(&f.llave, xml.clone(), "application/xml")
        .await
        .unwrap();
    let almacen: Arc<dyn AlmacenObjetos> = en.almacen.clone();
    let m = Metricas::default();
    // Sin liberar: el contenido se conserva (FE_WORKER_LIBERAR_XML=0).
    let p = ParametrosSubida {
        liberar: false,
        ..params()
    };
    assert_eq!(subir_lote(en.store(), &almacen, &m, &p).await.unwrap(), 1);
    assert_eq!(m.conteo_subidas("subido"), 1);
    let f1 = fila(&en, id).await;
    assert!(f1.subido && f1.en_base, "{f1:?}");
    assert_eq!(en.almacen.cantidad(), 1);

    // Confirmar otra vez (otro worker con el lease vencido) no cambia nada.
    let art: Uuid = fe_store::sqlx::query_scalar(
        "SELECT id FROM artefactos WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .fetch_one(en.store().pool())
    .await
    .unwrap();
    assert_eq!(en.store().marcar_subidos(&[art], false).await.unwrap(), 1);
    assert_eq!(fila(&en, id).await.subido_en, f1.subido_en);
    // Nada pendiente: un lote no reclama nada.
    assert_eq!(subir_lote(en.store(), &almacen, &m, &p).await.unwrap(), 0);
    // Liberar después.
    assert_eq!(en.store().marcar_subidos(&[art], true).await.unwrap(), 1);
    let f2 = fila(&en, id).await;
    assert!(f2.subido && !f2.en_base);
    assert_eq!(f2.subido_en, f1.subido_en);
}

#[tokio::test]
async fn otro_contenido_en_el_almacen_es_error_y_no_se_confirma() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-distinto", "100.00", false).await;
    let f = fila(&en, id).await;
    en.almacen
        .guardar(&f.llave, b"<otro/>".to_vec(), "application/xml")
        .await
        .unwrap();
    let almacen: Arc<dyn AlmacenObjetos> = en.almacen.clone();
    let m = Metricas::default();
    assert_eq!(
        subir_lote(en.store(), &almacen, &m, &params())
            .await
            .unwrap(),
        1
    );
    assert_eq!(m.conteo_subidas("objeto_distinto"), 1);
    let f = fila(&en, id).await;
    assert!(!f.subido && f.en_base, "no se confirma ni se libera: {f:?}");
    assert_eq!(f.error.as_deref(), Some("objeto_distinto"));
    // La descarga sigue saliendo de la base, con el SHA-256 registrado.
    let r = en.get(&format!("/v1/documentos/{id}/xml")).await;
    assert_eq!(r.estado.as_u16(), 200);
    assert_eq!(sha256(&r.cuerpo), f.sha);
}

#[tokio::test]
async fn worm_en_la_base() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-worm", "100.00", false).await;
    let pool = en.store().pool();
    // fe_worker no puede liberar los bytes antes de subir...
    let e = fe_store::sqlx::query(
        "UPDATE artefactos SET contenido = NULL WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(e.to_string().contains("contenido sin subir"), "{e}");
    // ... ni cambiarlos (mismo tamaño para no chocar con el CHECK) ...
    let e = fe_store::sqlx::query(
        "UPDATE artefactos SET contenido = set_byte(contenido, 0, 32)
          WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(e.to_string().contains("contenido inmutable"), "{e}");
    // ... ni tocar la llave o el hash (sin privilegio de columna).
    let e =
        fe_store::sqlx::query("UPDATE artefactos SET llave_objeto = 'x' WHERE documento_id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap_err();
    assert!(e.to_string().contains("permission denied"), "{e}");
    // Una subida confirmada no vuelve atrás.
    let almacen: Arc<dyn AlmacenObjetos> = en.almacen.clone();
    subir_lote(en.store(), &almacen, &Metricas::default(), &params())
        .await
        .unwrap();
    let e = fe_store::sqlx::query(
        "UPDATE artefactos SET subido_en = NULL WHERE documento_id = $1 AND tipo = 'xml_firmado'",
    )
    .bind(id)
    .execute(pool)
    .await
    .unwrap_err();
    assert!(e.to_string().contains("subida ya confirmada"), "{e}");
}

#[tokio::test]
async fn el_worker_sube_envia_y_libera() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-punta", "100.00", false).await;
    let w = en.worker("w-subidas", Arc::new(Fallas::default()));
    en.esperar_estado(id, EstadoDocumento::Aceptado).await;
    let store = en.store().clone();
    en.esperar(Duration::from_secs(20), "xml subido y liberado", || {
        let store = store.clone();
        async move {
            let (s, b): (bool, bool) = fe_store::sqlx::query_as(
                "SELECT subido_en IS NOT NULL, contenido IS NOT NULL FROM artefactos
                  WHERE documento_id = $1 AND tipo = 'xml_firmado'",
            )
            .bind(id)
            .fetch_one(store.pool())
            .await
            .unwrap();
            s && !b
        }
    })
    .await;
    assert!(w.metricas.conteo_subidas("subido") >= 1);
    w.detener().await;
    let f = fila(&en, id).await;
    assert_eq!(sha256(&en.almacen.leer(&f.llave).await.unwrap()), f.sha);
}

/// `FE_DIAN=ninguno`: sin contexto no se procesa el outbox, pero el XML que
/// emite la API sí se sube al almacén.
#[tokio::test]
async fn sin_dian_tambien_se_sube_el_xml() {
    let Some(en) = Entorno::nuevo().await else {
        return;
    };
    let (id, _) = en.emitir("s-sin-dian", "100.00", false).await;
    let p = fe_worker::config::Parametros {
        sondeo: Duration::from_millis(50),
        gracia: Duration::from_secs(5),
        subida: params(),
        ..Default::default()
    };
    let almacen: Arc<dyn AlmacenObjetos> = en.almacen.clone();
    let m = Arc::new(Metricas::default());
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let (store, m2) = (en.store().clone(), Arc::clone(&m));
    let tarea = tokio::spawn(async move {
        fe_worker::ejecutar_con_almacen(store, m2, None, Some(almacen), &p, async {
            let _ = rx.await;
        })
        .await;
    });
    en.esperar(Duration::from_secs(20), "xml subido sin DIAN", || {
        let m = Arc::clone(&m);
        async move { m.conteo_subidas("subido") == 1 }
    })
    .await;
    let _ = tx.send(());
    tarea.await.unwrap();
    let f = fila(&en, id).await;
    assert!(f.subido && !f.en_base, "{f:?}");
    assert_eq!(sha256(&en.almacen.leer(&f.llave).await.unwrap()), f.sha);
}
