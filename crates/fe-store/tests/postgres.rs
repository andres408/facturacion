//! Integración contra Postgres real (ver `fe_store::pruebas`): consecutivos
//! concurrentes, rango agotado, idempotencia (también concurrente), outbox
//! con SKIP LOCKED y leases, auditoría encadenada y su alteración, máquina
//! de estados, triggers de numeración, transacción del worker y permisos
//! de los roles `fe_api` y `fe_worker`.
//!
//! Sin `FE_PG_PRUEBAS_HOST` cada prueba se omite (salvo
//! `FE_PG_PRUEBAS_EXIGIR=1`, que la hace fallar).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use fe_store::auditoria::{EventoAuditoria, verificar_cadena};
use fe_store::entrega::EstadoEntrega;
use fe_store::outbox::Reprogramado;
use fe_store::pii::{AdquirenteCifrado, ClavePii};
use fe_store::pruebas::{BdPrueba, bd, hoy, nit_aleatorio};
use fe_store::{
    ClaseDocumento, EmisionEnCurso, ErrorStore, EstadoDocumento, EstadoIdempotencia, EventoOutbox,
    InicioEmision, NuevoArtefacto, NuevoDocumento, NumeroAsignado, Store, TipoArtefacto,
};
use rust_decimal::Decimal;
use secrecy::SecretString;
use sqlx::{AssertSqlSafe, Connection as _, PgConnection};
use uuid::Uuid;

macro_rules! con_bd {
    () => {
        match bd().await {
            Some(b) => b,
            None => return,
        }
    };
}

fn clave_pii() -> ClavePii {
    // Llave ficticia de pruebas.
    ClavePii::desde_hex(1, &SecretString::from("2a".repeat(32))).unwrap()
}

fn adquirente(emisor_id: Uuid, numero: &str) -> AdquirenteCifrado {
    let k = clave_pii();
    let huella = k.huella(emisor_id, "13", numero);
    AdquirenteCifrado {
        emisor_id,
        identificacion_hmac: huella,
        identificacion_cifrada: k
            .cifrar(emisor_id, &huella, "identificacion", numero)
            .unwrap(),
        razon_social_cifrada: k
            .cifrar(emisor_id, &huella, "razon_social", "Persona de Prueba")
            .unwrap(),
        correo_cifrado: Some(
            k.cifrar(emisor_id, &huella, "correo", "persona@example.com")
                .unwrap(),
        ),
        clave_version: 1,
    }
}

fn cufe_ficticio() -> String {
    format!(
        "{}{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

/// Inserta un documento (con artefacto y outbox) dentro de `em`.
async fn insertar_documento(
    em: &mut EmisionEnCurso,
    clase: ClaseDocumento,
    numero: NumeroAsignado,
) -> Uuid {
    let emisor_id = em.emisor_id();
    let adq = em
        .guardar_adquirente(&adquirente(emisor_id, "1020304050"))
        .await
        .unwrap();
    let id = Uuid::new_v4();
    let cufe = cufe_ficticio();
    em.registrar_documento(&NuevoDocumento {
        id,
        clase,
        tipo_documento: "01".into(),
        numero,
        cufe: cufe.clone(),
        estado: EstadoDocumento::Firmado,
        emitido_en: time::OffsetDateTime::now_utc(),
        moneda: "COP".into(),
        valor_bruto: Decimal::new(10_000, 2),
        base_imponible: Decimal::new(10_000, 2),
        valor_impuestos: Decimal::new(1_900, 2),
        valor_total: Decimal::new(11_900, 2),
        adquirente_id: adq,
        referencia_id: None,
    })
    .await
    .unwrap();
    em.registrar_artefacto(&NuevoArtefacto {
        documento_id: id,
        tipo: TipoArtefacto::XmlFirmado,
        llave_objeto: format!("pruebas/{id}/xml_firmado.xml"),
        sha256: [7; 32],
        tamano: 10,
        tipo_contenido: "application/xml".into(),
    })
    .await
    .unwrap();
    em.encolar(id, EventoOutbox::EnviarDian).await.unwrap();
    em.auditar(&EventoAuditoria::nuevo(emisor_id, "documento.emitido", Some(id)).con("cufe", cufe))
        .await
        .unwrap();
    id
}

async fn emisor_con_rango(b: &BdPrueba, desde: i64, hasta: i64) -> (Uuid, Uuid) {
    let e = b.emisor(&nit_aleatorio(), serde_json::json!({})).await;
    let r = b
        .rango(e, ClaseDocumento::Factura, "SETP", desde, hasta)
        .await;
    (e, r)
}

/// Crea un documento completo y confirma.
async fn crear_documento(store: &Store, emisor_id: Uuid) -> Uuid {
    let mut em = store.iniciar_emision_sin_llave(emisor_id).await.unwrap();
    let n = em
        .asignar_numero(ClaseDocumento::Factura, None, hoy())
        .await
        .unwrap();
    let id = insertar_documento(&mut em, ClaseDocumento::Factura, n).await;
    em.confirmar().await.unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn consecutivos_concurrentes_sin_huecos_ni_duplicados() {
    let b = con_bd!();
    let (e, r) = emisor_con_rango(&b, 990_000_000, 995_000_000).await;
    let store = Arc::new(b.api.clone());
    let n = 40;
    let mut tareas = Vec::new();
    for i in 0..n {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            let mut em = store.iniciar_emision_sin_llave(e).await.unwrap();
            let num = em
                .asignar_numero(ClaseDocumento::Factura, Some("SETP"), hoy())
                .await
                .unwrap();
            if i % 5 == 0 {
                // Falla después de asignar: el número no se consume.
                em.revertir().await.unwrap();
                return None;
            }
            insertar_documento(&mut em, ClaseDocumento::Factura, num.clone()).await;
            em.confirmar().await.unwrap();
            Some(num.consecutivo)
        }));
    }
    let mut confirmados = Vec::new();
    for t in tareas {
        if let Some(c) = t.await.unwrap() {
            confirmados.push(c);
        }
    }
    confirmados.sort_unstable();
    let esperado: Vec<i64> = (990_000_000..990_000_000 + 32).collect();
    assert_eq!(confirmados, esperado, "sin huecos ni duplicados");

    let docs = b.api.documentos_del_rango(r).await.unwrap();
    let numeros: BTreeSet<_> = docs.iter().map(|d| d.numero.clone()).collect();
    assert_eq!(numeros.len(), 32);
    assert!(numeros.contains("SETP990000000"));
    assert!(numeros.contains("SETP990000031"));
    let siguiente: i64 =
        sqlx::query_scalar("SELECT siguiente FROM rangos_numeracion WHERE id = $1")
            .bind(r)
            .fetch_one(b.api.pool())
            .await
            .unwrap();
    assert_eq!(siguiente, 990_000_032);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rango_agotado_da_error_tipado_tambien_en_concurrencia() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 3).await;
    let store = Arc::new(b.api.clone());
    let mut tareas = Vec::new();
    for _ in 0..6 {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            let mut em = store.iniciar_emision_sin_llave(e).await.unwrap();
            match em
                .asignar_numero(ClaseDocumento::Factura, None, hoy())
                .await
            {
                Ok(n) => {
                    insertar_documento(&mut em, ClaseDocumento::Factura, n).await;
                    em.confirmar().await.unwrap();
                    Ok(())
                }
                Err(err) => Err(err),
            }
        }));
    }
    let mut ok = 0;
    let mut agotado = 0;
    for t in tareas {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(ErrorStore::RangoAgotado(ClaseDocumento::Factura)) => agotado += 1,
            Err(otro) => panic!("error inesperado: {otro}"),
        }
    }
    assert_eq!((ok, agotado), (3, 3));

    // Sin rango para la clase: otro error tipado.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    assert!(matches!(
        em.asignar_numero(ClaseDocumento::NotaCredito, None, hoy())
            .await,
        Err(ErrorStore::SinRangoVigente(ClaseDocumento::NotaCredito))
    ));
}

#[tokio::test]
async fn rango_fuera_de_vigencia_no_se_usa() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 100).await;
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let lejos = hoy().saturating_add(time::Duration::days(800));
    assert!(matches!(
        em.asignar_numero(ClaseDocumento::Factura, None, lejos)
            .await,
        Err(ErrorStore::SinRangoVigente(_))
    ));
}

#[tokio::test]
async fn idempotencia_repite_respuesta_y_rechaza_otro_cuerpo() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 100).await;
    let ttl = Duration::from_secs(3600);
    let h1 = [1u8; 32];

    let InicioEmision::Nueva(mut em) = b.api.iniciar_emision(e, "llave-1", &h1, ttl).await.unwrap()
    else {
        panic!("se esperaba nueva");
    };
    let n = em
        .asignar_numero(ClaseDocumento::Factura, None, hoy())
        .await
        .unwrap();
    let id = insertar_documento(&mut em, ClaseDocumento::Factura, n).await;
    em.guardar_respuesta(201, b"{\"ok\":1}", Some(id))
        .await
        .unwrap();
    em.confirmar().await.unwrap();

    match b.api.iniciar_emision(e, "llave-1", &h1, ttl).await.unwrap() {
        InicioEmision::Repetida(r) => {
            assert_eq!(r.estado_http, 201);
            assert_eq!(r.cuerpo, b"{\"ok\":1}");
            assert_eq!(r.documento_id, Some(id));
        }
        otro => panic!("se esperaba repetida: {otro:?}"),
    }
    assert!(matches!(
        b.api
            .iniciar_emision(e, "llave-1", &[2u8; 32], ttl)
            .await
            .unwrap(),
        InicioEmision::Conflicto
    ));

    // Una transacción revertida no deja la llave tomada.
    let InicioEmision::Nueva(em) = b.api.iniciar_emision(e, "llave-2", &h1, ttl).await.unwrap()
    else {
        panic!("se esperaba nueva");
    };
    em.revertir().await.unwrap();
    assert!(matches!(
        b.api.iniciar_emision(e, "llave-2", &h1, ttl).await.unwrap(),
        InicioEmision::Nueva(_)
    ));
}

#[tokio::test]
async fn idempotencia_vence() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 100).await;
    let InicioEmision::Nueva(mut em) = b
        .api
        .iniciar_emision(e, "corta", &[1; 32], Duration::from_millis(50))
        .await
        .unwrap()
    else {
        panic!("nueva");
    };
    em.guardar_respuesta(201, b"{}", None).await.unwrap();
    em.confirmar().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    // Vencida: la llave se puede reutilizar con otro cuerpo.
    let InicioEmision::Nueva(em) = b
        .api
        .iniciar_emision(e, "corta", &[9; 32], Duration::from_secs(60))
        .await
        .unwrap()
    else {
        panic!("vencida debe ser nueva");
    };
    // Sin confirmar: la fila vencida original sigue ahí y la purga la borra.
    em.revertir().await.unwrap();
    assert_eq!(b.worker.purgar_idempotencia().await.unwrap(), 1);
    assert_eq!(b.worker.purgar_idempotencia().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn idempotencia_concurrente_crea_un_solo_documento() {
    let b = con_bd!();
    let (e, r) = emisor_con_rango(&b, 1, 100).await;
    let store = Arc::new(b.api.clone());
    let mut tareas = Vec::new();
    for _ in 0..12 {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            match store
                .iniciar_emision(e, "misma", &[5; 32], Duration::from_secs(60))
                .await
                .unwrap()
            {
                InicioEmision::Nueva(mut em) => {
                    let n = em
                        .asignar_numero(ClaseDocumento::Factura, None, hoy())
                        .await
                        .unwrap();
                    // Ventana amplia para que las demás choquen con la llave.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let id = insertar_documento(&mut em, ClaseDocumento::Factura, n).await;
                    let cuerpo = format!("{{\"id\":\"{id}\"}}").into_bytes();
                    em.guardar_respuesta(201, &cuerpo, Some(id)).await.unwrap();
                    em.confirmar().await.unwrap();
                    (true, cuerpo)
                }
                InicioEmision::Repetida(r) => (false, r.cuerpo),
                InicioEmision::Conflicto => panic!("mismo hash no es conflicto"),
            }
        }));
    }
    let mut nuevas = 0;
    let mut cuerpos = BTreeSet::new();
    for t in tareas {
        let (nueva, cuerpo) = t.await.unwrap();
        nuevas += usize::from(nueva);
        cuerpos.insert(cuerpo);
    }
    assert_eq!(nuevas, 1);
    assert_eq!(cuerpos.len(), 1, "todas devuelven la misma respuesta");
    assert_eq!(b.api.documentos_del_rango(r).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_skip_locked_leases_y_fencing() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 1000).await;
    for _ in 0..20 {
        crear_documento(&b.api, e).await;
    }
    // Cuatro workers en paralelo: conjuntos disjuntos que cubren todo.
    let store = Arc::new(b.worker.clone());
    let mut tareas = Vec::new();
    for w in 0..4 {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            store
                .reclamar_outbox(&format!("w{w}"), 5, Duration::from_secs(60))
                .await
                .unwrap()
        }));
    }
    let mut ids = BTreeSet::new();
    let mut por_worker = Vec::new();
    for t in tareas {
        let v = t.await.unwrap();
        assert_eq!(v.len(), 5);
        for j in &v {
            assert!(ids.insert(j.id), "evento reclamado dos veces");
            assert_eq!(j.evento, EventoOutbox::EnviarDian);
            assert_eq!(j.intento, 1);
            assert_eq!(j.emisor_id, e);
        }
        por_worker.push(v);
    }
    assert_eq!(ids.len(), 20);
    assert!(
        b.worker
            .reclamar_outbox("otro", 10, Duration::from_secs(60))
            .await
            .unwrap()
            .is_empty()
    );
    let (pendientes, _) = b.worker.resumen_outbox().await.unwrap();
    assert_eq!(pendientes, 20);

    // Fencing: solo el dueño del lease completa.
    let j0 = &por_worker[0][0];
    assert!(matches!(
        b.worker.completar_outbox(j0.id, "w1").await,
        Err(ErrorStore::LeasePerdido)
    ));
    b.worker.completar_outbox(j0.id, "w0").await.unwrap();
    assert!(matches!(
        b.worker.completar_outbox(j0.id, "w0").await,
        Err(ErrorStore::LeasePerdido)
    ));

    // Reprogramar sin retraso: otro worker lo toma con intento 2.
    let j1 = &por_worker[0][1];
    assert_eq!(
        b.worker
            .reprogramar_outbox(j1.id, "w0", Duration::ZERO, "dian:timeout")
            .await
            .unwrap(),
        Reprogramado::Reintentar
    );
    let v = b
        .worker
        .reclamar_outbox("w9", 10, Duration::from_millis(30))
        .await
        .unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].id, v[0].intento), (j1.id, 2));

    // Lease vencido: otro worker lo recupera y el anterior pierde el fencing.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let v2 = b
        .worker
        .reclamar_outbox("w10", 10, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(v2.len(), 1);
    assert_eq!((v2[0].id, v2[0].intento), (j1.id, 3));
    assert!(matches!(
        b.worker.completar_outbox(j1.id, "w9").await,
        Err(ErrorStore::LeasePerdido)
    ));

    // Intentos agotados: fallido.
    sqlx::query("UPDATE outbox SET max_intentos = 3 WHERE id = $1")
        .bind(j1.id)
        .execute(b.migrador.pool())
        .await
        .unwrap();
    assert_eq!(
        b.worker
            .reprogramar_outbox(j1.id, "w10", Duration::ZERO, "dian:99")
            .await
            .unwrap(),
        Reprogramado::Fallido
    );
    assert!(
        b.worker
            .reclamar_outbox("w11", 10, Duration::from_secs(60))
            .await
            .unwrap()
            .iter()
            .all(|t| t.id != j1.id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn auditoria_encadenada_concurrente_y_alteracion_detectada() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 1000).await;
    let store = Arc::new(b.api.clone());
    let mut tareas = Vec::new();
    for i in 0..20 {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            store
                .auditar(&EventoAuditoria::nuevo(e, "prueba.evento", None).con("i", i.to_string()))
                .await
                .unwrap();
        }));
    }
    for t in tareas {
        t.await.unwrap();
    }
    let informe = verificar_cadena(b.api.pool(), e).await.unwrap();
    assert_eq!(informe.eventos, 20);

    // El rol app no puede alterar la auditoría ni la cabeza.
    for sql in [
        "UPDATE auditoria SET evento = evento WHERE secuencia = 1",
        "DELETE FROM auditoria WHERE secuencia = 1",
        "TRUNCATE auditoria",
        "UPDATE auditoria_cadenas SET ultima_secuencia = 0",
    ] {
        let err = sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(b.api.pool())
            .await
            .expect_err(sql);
        assert_eq!(
            ErrorStore::from(err).sqlstate().as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // Ni el dueño (trigger solo-inserción).
    let err = sqlx::query("UPDATE auditoria SET evento = evento WHERE secuencia = 1")
        .execute(b.migrador.pool())
        .await
        .expect_err("dueño");
    assert_eq!(ErrorStore::from(err).sqlstate().as_deref(), Some("42501"));

    // Un superusuario que se salta los triggers altera el evento 7: se detecta.
    let mut admin = b.conexion_admin().await;
    sqlx::raw_sql(
        "SET session_replication_role = replica;
         UPDATE fe.auditoria SET evento = replace(evento, '\"i\"', '\"j\"') WHERE secuencia = 7;
         SET session_replication_role = origin;",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    match verificar_cadena(b.api.pool(), e).await {
        Err(ErrorStore::AuditoriaAlterada { secuencia, .. }) => assert_eq!(secuencia, 7),
        otro => panic!("alteración no detectada: {otro:?}"),
    }
    admin.close().await.unwrap();
}

#[tokio::test]
async fn auditoria_detecta_borrado_de_la_ultima_fila() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    for i in 0..3 {
        b.api
            .auditar(&EventoAuditoria::nuevo(e, "prueba.evento", None).con("i", i.to_string()))
            .await
            .unwrap();
    }
    let mut admin = b.conexion_admin().await;
    sqlx::raw_sql(
        "SET session_replication_role = replica;
         DELETE FROM fe.auditoria WHERE secuencia = 3;
         SET session_replication_role = origin;",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    assert!(matches!(
        verificar_cadena(b.api.pool(), e).await,
        Err(ErrorStore::AuditoriaAlterada { secuencia: 0, .. })
    ));
    admin.close().await.unwrap();
}

#[tokio::test]
async fn maquina_de_estados_en_rust_y_en_la_base() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    use EstadoDocumento::*;
    b.worker
        .transicionar(e, id, Firmado, Enviado, None)
        .await
        .unwrap();
    // Estado actual distinto del esperado.
    assert!(matches!(
        b.worker.transicionar(e, id, Firmado, Enviado, None).await,
        Err(ErrorStore::TransicionInvalida { .. })
    ));
    // Transición no permitida (Rust).
    assert!(matches!(
        b.worker.transicionar(e, id, Enviado, Firmado, None).await,
        Err(ErrorStore::TransicionInvalida { .. })
    ));
    // Transición no permitida (trigger), aunque se salte Rust.
    let err = sqlx::query("UPDATE documentos SET estado = 'firmado' WHERE id = $1")
        .bind(id)
        .execute(b.worker.pool())
        .await
        .expect_err("trigger");
    assert_eq!(ErrorStore::from(err).sqlstate().as_deref(), Some("23514"));
    b.worker
        .transicionar(e, id, Enviado, Aceptado, Some("00"))
        .await
        .unwrap();
    let d = b.api.documento(e, id).await.unwrap().unwrap();
    assert_eq!(d.estado, Aceptado);
    assert_eq!(d.codigo_dian.as_deref(), Some("00"));
    // Otro emisor no lo ve.
    assert!(b.api.documento(Uuid::new_v4(), id).await.unwrap().is_none());
    // Auditoría: emitido + 2 transiciones.
    assert_eq!(verificar_cadena(b.api.pool(), e).await.unwrap().eventos, 3);
}

async fn denegadas(store: &Store, sentencias: &[String]) {
    for sql in sentencias {
        let err = sqlx::raw_sql(AssertSqlSafe(sql.as_str()))
            .execute(store.pool())
            .await
            .expect_err(sql);
        let estado = ErrorStore::from(err).sqlstate();
        assert!(
            matches!(estado.as_deref(), Some("42501" | "42809")),
            "{sql}: {estado:?}"
        );
    }
}

async fn sin_privilegios_de_administracion(cfg: &fe_store::ConfigPg) {
    let mut c = PgConnection::connect_with(&cfg.opciones()).await.unwrap();
    let (sup, crea_rol, crea_bd): (bool, bool, bool) = sqlx::query_as(
        "SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(!sup && !crea_rol && !crea_bd);
    let propias: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'fe' AND pg_get_userbyid(c.relowner) = current_user",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(propias, 0);
    c.close().await.unwrap();
}

#[tokio::test]
async fn permisos_minimos_del_rol_api() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    b.api.verificar_esquema().await.unwrap();
    denegadas(
        &b.api,
        &[
            format!("DELETE FROM documentos WHERE id = '{id}'"),
            format!("UPDATE documentos SET numero = 'X1' WHERE id = '{id}'"),
            // Sin transiciones de envío: eso es del worker.
            format!("UPDATE documentos SET estado = 'enviado' WHERE id = '{id}'"),
            format!("UPDATE documentos SET codigo_dian = '00' WHERE id = '{id}'"),
            "INSERT INTO emisores (id, nit, datos, ambiente, secretos_ref) \
             VALUES (gen_random_uuid(), '123456789', '{}', 2, 'x')"
                .to_owned(),
            "UPDATE rangos_numeracion SET hasta = hasta + 1".to_owned(),
            "UPDATE rangos_numeracion SET activo = false".to_owned(),
            "DELETE FROM artefactos".to_owned(),
            "UPDATE artefactos SET sha256 = sha256".to_owned(),
            // Sin leases ni completar eventos.
            "UPDATE outbox SET completado_en = now()".to_owned(),
            "UPDATE outbox SET bloqueado_por = 'api'".to_owned(),
            "DELETE FROM outbox".to_owned(),
            "DELETE FROM adquirentes".to_owned(),
            // No puede leer la PII cifrada (solo el worker, para la entrega).
            "SELECT correo_cifrado FROM adquirentes".to_owned(),
            "SELECT razon_social_cifrada FROM adquirentes".to_owned(),
            "SELECT * FROM adquirentes".to_owned(),
            // La purga de idempotencia es del worker.
            "DELETE FROM idempotencia".to_owned(),
            "SELECT cliente FROM accesos".to_owned(),
            "DELETE FROM accesos".to_owned(),
            "CREATE TABLE fe.intrusa (x int)".to_owned(),
            "CREATE TABLE public.intrusa (x int)".to_owned(),
            "ALTER TABLE documentos DISABLE TRIGGER ALL".to_owned(),
        ],
    )
    .await;
    sin_privilegios_de_administracion(&b.cfg_api).await;
}

#[tokio::test]
async fn permisos_minimos_del_rol_worker() {
    let b = con_bd!();
    let (e, r) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    b.worker.verificar_esquema().await.unwrap();
    denegadas(
        &b.worker,
        &[
            // No numera.
            format!("UPDATE rangos_numeracion SET siguiente = siguiente + 1 WHERE id = '{r}'"),
            "INSERT INTO rangos_numeracion (id, emisor_id, clase, desde, hasta, siguiente, \
             vigencia_desde, vigencia_hasta) SELECT gen_random_uuid(), id, 'nota_credito', \
             1, 2, 1, now(), now() FROM emisores LIMIT 1"
                .to_owned(),
            // No crea documentos ni cambia lo inmutable.
            "INSERT INTO documentos SELECT * FROM documentos LIMIT 1".to_owned(),
            format!("UPDATE documentos SET valor_total = 0 WHERE id = '{id}'"),
            format!("DELETE FROM documentos WHERE id = '{id}'"),
            "INSERT INTO adquirentes SELECT * FROM adquirentes LIMIT 1".to_owned(),
            "UPDATE adquirentes SET correo_cifrado = NULL".to_owned(),
            "INSERT INTO idempotencia (emisor_id, llave, hash_peticion, creado_en, expira_en) \
             SELECT id, 'x', '\\x00', now(), now() + interval '1 day' FROM emisores LIMIT 1"
                .to_owned(),
            "UPDATE idempotencia SET respuesta = NULL".to_owned(),
            "DELETE FROM artefactos".to_owned(),
            "DELETE FROM outbox".to_owned(),
            "UPDATE outbox SET documento_id = documento_id".to_owned(),
            "INSERT INTO accesos (emisor_id, documento_id, cliente, recurso) \
             SELECT emisor_id, id, 'w', 'xml' FROM documentos LIMIT 1"
                .to_owned(),
            "INSERT INTO emisores (id, nit, datos, ambiente, secretos_ref) \
             VALUES (gen_random_uuid(), '123456789', '{}', 2, 'x')"
                .to_owned(),
            "UPDATE auditoria SET evento = evento".to_owned(),
            "CREATE TABLE fe.intrusa (x int)".to_owned(),
            // Nombres y entregas: no se borran ni se reescriben.
            "DELETE FROM entregas".to_owned(),
            "UPDATE entregas SET message_id = message_id".to_owned(),
            "DELETE FROM archivos_documento".to_owned(),
            "UPDATE archivos_documento SET nombre = nombre".to_owned(),
            "DELETE FROM consecutivos_archivo".to_owned(),
        ],
    )
    .await;
    sin_privilegios_de_administracion(&b.cfg_worker).await;
    // Sí puede purgar la idempotencia vencida.
    b.worker.purgar_idempotencia().await.unwrap();
}

#[tokio::test]
async fn siguiente_solo_avanza_de_a_uno_y_documento_dentro_del_rango() {
    let b = con_bd!();
    let (e, r) = emisor_con_rango(&b, 1, 10).await;
    let violacion = |res: Result<sqlx::postgres::PgQueryResult, sqlx::Error>| {
        ErrorStore::from(res.expect_err("debía fallar")).sqlstate()
    };
    // Ni la API ni el dueño del esquema pueden saltar o retroceder.
    for (store, sql) in [
        (
            &b.api,
            "UPDATE rangos_numeracion SET siguiente = siguiente + 5 WHERE id = $1",
        ),
        (
            &b.api,
            "UPDATE rangos_numeracion SET siguiente = siguiente - 1 WHERE id = $1",
        ),
        (
            &b.migrador,
            "UPDATE rangos_numeracion SET siguiente = siguiente + 2 WHERE id = $1",
        ),
        (
            &b.migrador,
            "UPDATE rangos_numeracion SET hasta = hasta + 100 WHERE id = $1",
        ),
    ] {
        let res = sqlx::query(sql).bind(r).execute(store.pool()).await;
        assert_eq!(violacion(res).as_deref(), Some("23514"), "{sql}");
    }

    // Documento con un consecutivo no asignado (>= siguiente): rechazado.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let mut n = em
        .asignar_numero(ClaseDocumento::Factura, None, hoy())
        .await
        .unwrap();
    n.consecutivo += 3;
    n.numero = format!("{}{}", n.prefijo, n.consecutivo);
    let adq = em
        .guardar_adquirente(&adquirente(e, "1020304050"))
        .await
        .unwrap();
    let doc = |numero: NumeroAsignado, emitido_en| NuevoDocumento {
        id: Uuid::new_v4(),
        clase: ClaseDocumento::Factura,
        tipo_documento: "01".into(),
        numero,
        cufe: cufe_ficticio(),
        estado: EstadoDocumento::Firmado,
        emitido_en,
        moneda: "COP".into(),
        valor_bruto: Decimal::ONE,
        base_imponible: Decimal::ONE,
        valor_impuestos: Decimal::ZERO,
        valor_total: Decimal::ONE,
        adquirente_id: adq,
        referencia_id: None,
    };
    let ahora = time::OffsetDateTime::now_utc();
    let err = em
        .registrar_documento(&doc(n.clone(), ahora))
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate().as_deref(), Some("23514"));
    drop(em);

    // Fecha de emisión fuera de la vigencia (vigencia = hoy ± 1 año).
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let n = em
        .asignar_numero(ClaseDocumento::Factura, None, hoy())
        .await
        .unwrap();
    // (La transacción anterior se revirtió: el adquirente es nuevo.)
    let adq2 = em
        .guardar_adquirente(&adquirente(e, "1020304050"))
        .await
        .unwrap();
    let lejos = ahora + time::Duration::days(800);
    let err = em
        .registrar_documento(&NuevoDocumento {
            adquirente_id: adq2,
            ..doc(n, lejos)
        })
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate().as_deref(), Some("23514"));
}

#[tokio::test]
async fn transaccion_del_worker_atomica_y_con_fencing() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    let t = b
        .worker
        .reclamar_outbox("w1", 1, Duration::from_secs(60))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!((t.documento_id, t.emisor_id), (Some(id), e));
    use EstadoDocumento::*;

    // Soltar la transacción sin completar: nada cambia.
    let mut tx = b.worker.abrir_trabajo(&t, "w1").await.unwrap();
    tx.transicionar(Firmado, Enviado, None).await.unwrap();
    drop(tx);
    assert_eq!(
        b.api.documento(e, id).await.unwrap().unwrap().estado,
        Firmado
    );

    // Otro worker no puede abrirla (fencing).
    assert!(matches!(
        b.worker.abrir_trabajo(&t, "w2").await,
        Err(ErrorStore::LeasePerdido)
    ));

    // Transición + artefacto + completar + siguiente evento: todo junto.
    let mut tx = b.worker.abrir_trabajo(&t, "w1").await.unwrap();
    tx.transicionar(Firmado, Enviado, None).await.unwrap();
    tx.transicionar(Enviado, Aceptado, Some("00"))
        .await
        .unwrap();
    tx.registrar_artefacto(&NuevoArtefacto {
        documento_id: id,
        tipo: TipoArtefacto::ApplicationResponse,
        llave_objeto: format!("pruebas/{id}/application-response.xml"),
        sha256: [9; 32],
        tamano: 5,
        tipo_contenido: "application/xml".into(),
    })
    .await
    .unwrap();
    let ids = tx
        .completar(&[(EventoOutbox::EntregarAdquirente, Duration::ZERO)])
        .await
        .unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(
        b.api.documento(e, id).await.unwrap().unwrap().estado,
        Aceptado
    );
    assert!(
        b.api
            .artefacto(id, TipoArtefacto::ApplicationResponse)
            .await
            .unwrap()
            .is_some()
    );
    let siguiente = b
        .worker
        .reclamar_outbox("w3", 10, Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(siguiente.len(), 1);
    assert_eq!(siguiente[0].evento, EventoOutbox::EntregarAdquirente);
    // Ya completado: no se puede reabrir.
    assert!(matches!(
        b.worker.abrir_trabajo(&t, "w1").await,
        Err(ErrorStore::LeasePerdido)
    ));
    // Correo para la entrega: solo el worker lo puede leer.
    use secrecy::ExposeSecret as _;
    let correo = b
        .worker
        .correo_adquirente(id, &clave_pii())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(correo.expose_secret(), "persona@example.com");
    assert!(b.api.correo_adquirente(id, &clave_pii()).await.is_err());
    // Auditoría: emitido + 2 transiciones (la transacción soltada no dejó nada).
    assert_eq!(verificar_cadena(b.api.pool(), e).await.unwrap().eventos, 3);
}

#[tokio::test]
async fn reclamar_marca_fallidos_los_que_agotaron_intentos() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    crear_documento(&b.api, e).await;
    let t = b
        .worker
        .reclamar_outbox("w1", 1, Duration::from_millis(20))
        .await
        .unwrap()
        .pop()
        .unwrap();
    // Último intento y el worker "muere": el lease vence.
    sqlx::query("UPDATE outbox SET max_intentos = 1 WHERE id = $1")
        .bind(t.id)
        .execute(b.migrador.pool())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        b.worker
            .reclamar_outbox("w2", 10, Duration::from_secs(60))
            .await
            .unwrap()
            .is_empty()
    );
    let (fallido, error): (bool, Option<String>) =
        sqlx::query_as("SELECT fallido_en IS NOT NULL, ultimo_error FROM outbox WHERE id = $1")
            .bind(t.id)
            .fetch_one(b.worker.pool())
            .await
            .unwrap();
    assert!(fallido);
    assert_eq!(error.as_deref(), Some("intentos_agotados"));
}

#[tokio::test]
async fn consulta_de_idempotencia_sin_bloqueo() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let h = [1u8; 32];
    let ttl = Duration::from_secs(60);
    assert_eq!(
        b.api.consultar_idempotencia(e, "k", &h).await.unwrap(),
        EstadoIdempotencia::Libre
    );
    let InicioEmision::Nueva(mut em) = b.api.iniciar_emision(e, "k", &h, ttl).await.unwrap() else {
        panic!("nueva")
    };
    // En curso (sin confirmar): para otra sesión sigue libre.
    assert_eq!(
        b.api.consultar_idempotencia(e, "k", &h).await.unwrap(),
        EstadoIdempotencia::Libre
    );
    em.guardar_respuesta(201, b"{}", None).await.unwrap();
    em.confirmar().await.unwrap();
    assert!(matches!(
        b.api.consultar_idempotencia(e, "k", &h).await.unwrap(),
        EstadoIdempotencia::Repetida(r) if r.estado_http == 201
    ));
    assert_eq!(
        b.api
            .consultar_idempotencia(e, "k", &[2; 32])
            .await
            .unwrap(),
        EstadoIdempotencia::Conflicto
    );
}

#[tokio::test]
async fn pii_del_adquirente_no_queda_en_claro() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    crear_documento(&b.api, e).await;
    // Segundo documento al mismo adquirente: se reutiliza la fila.
    crear_documento(&b.api, e).await;
    type Fila = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Vec<u8>);
    let filas: Vec<Fila> = sqlx::query_as(
        "SELECT identificacion_cifrada, razon_social_cifrada, correo_cifrado, identificacion_hmac
           FROM adquirentes WHERE emisor_id = $1",
    )
    .bind(e)
    .fetch_all(b.worker.pool())
    .await
    .unwrap();
    assert_eq!(filas.len(), 1);
    let (id, nombre, correo, huella) = &filas[0];
    for (col, claro) in [
        (id, "1020304050".as_bytes()),
        (nombre, b"Persona".as_slice()),
        (correo.as_ref().unwrap(), b"example.com".as_slice()),
    ] {
        assert!(!col.windows(claro.len()).any(|w| w == claro));
    }
    let k = clave_pii();
    let mut h = [0u8; 32];
    h.copy_from_slice(huella);
    use secrecy::ExposeSecret as _;
    assert_eq!(
        k.descifrar(e, &h, "correo", correo.as_ref().unwrap())
            .unwrap()
            .expose_secret(),
        "persona@example.com"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn nombres_de_archivo_consecutivos_estables_y_sin_repetir() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 100).await;
    let mut docs = Vec::new();
    for _ in 0..12 {
        docs.push(crear_documento(&b.api, e).await);
    }
    let armar = |c: u32| Some(format!("fv090000000100026{c:08X}.xml"));
    // Concurrentes: cada documento un consecutivo distinto, sin huecos.
    let store = Arc::new(b.worker.clone());
    let mut tareas = Vec::new();
    for d in docs.clone() {
        let store = Arc::clone(&store);
        tareas.push(tokio::spawn(async move {
            store
                .nombre_archivo(e, d, "fv", 2026, |c| {
                    Some(format!("fv090000000100026{c:08X}.xml"))
                })
                .await
                .unwrap()
        }));
    }
    let mut vistos = BTreeSet::new();
    for t in tareas {
        assert!(vistos.insert(t.await.unwrap().consecutivo));
    }
    assert_eq!(vistos, (1..=12).collect());
    // Estable: el mismo documento recibe el mismo nombre (no gasta otro).
    let a = b
        .worker
        .nombre_archivo(e, docs[0], "fv", 2026, armar)
        .await
        .unwrap();
    let a2 = b
        .worker
        .nombre_archivo(e, docs[0], "fv", 2026, armar)
        .await
        .unwrap();
    assert_eq!(a, a2);
    // Otro tipo y otro año: contador propio.
    let z = b
        .worker
        .nombre_archivo(e, docs[0], "z", 2026, |c| {
            Some(format!("z090000000100026{c:08X}.zip"))
        })
        .await
        .unwrap();
    assert_eq!(z.consecutivo, 1);
    // Nombre inválido: lo rechaza la base (CHECK) o el armado.
    assert!(
        b.worker
            .nombre_archivo(e, docs[1], "ad", 2026, |_| Some("../x.xml".into()))
            .await
            .is_err()
    );
    assert!(
        b.worker
            .nombre_archivo(e, docs[1], "xx", 2026, |_| None)
            .await
            .is_err()
    );
    // fe_api no puede tocar estas tablas.
    denegadas(
        &b.api,
        &[
            "INSERT INTO consecutivos_archivo VALUES (gen_random_uuid(), 'fv', 2026, 1)".to_owned(),
            "SELECT * FROM archivos_documento".to_owned(),
            "UPDATE entregas SET estado = 'enviado'".to_owned(),
            "SELECT message_id FROM entregas".to_owned(),
        ],
    )
    .await;
}

#[tokio::test]
async fn entregas_idempotentes_y_sin_retroceso() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    let id2 = crear_documento(&b.api, e).await;
    assert!(b.worker.entrega(id).await.unwrap().is_none());
    let trabajos = b
        .worker
        .reclamar_outbox("w-e", 10, Duration::from_secs(60))
        .await
        .unwrap();
    let t = trabajos
        .iter()
        .find(|t| t.documento_id == Some(id))
        .unwrap()
        .clone();
    let t2 = trabajos
        .iter()
        .find(|t| t.documento_id == Some(id2))
        .unwrap()
        .clone();
    let iniciar = |t: fe_store::outbox::TrabajoOutbox, mid: String| {
        let w = b.worker.clone();
        async move {
            let mut tx = w.abrir_trabajo(&t, "w-e").await?;
            let e = tx.iniciar_envio_correo(&mid).await?;
            tx.confirmar().await?;
            Ok::<_, fe_store::ErrorStore>(e)
        }
    };
    let mid = format!("<{id}@fe.example.com>");
    let a = iniciar(t.clone(), mid.clone()).await.unwrap();
    assert_eq!(a.estado, EstadoEntrega::Enviando);
    assert_eq!(a.intentos, 1);
    b.worker
        .registrar_error_correo(id, "smtp-transitorio-451")
        .await
        .unwrap();
    // Otro intento: mismo Message-ID aunque se pida otro.
    let a = iniciar(t.clone(), "<otro@fe.example.com>".into())
        .await
        .unwrap();
    assert_eq!(a.intentos, 2);
    assert_eq!(a.message_id, mid);
    b.worker.marcar_correo_enviado(id).await.unwrap();
    // Enviada: no se reabre ni se vuelve a marcar.
    let a = iniciar(t.clone(), mid.clone()).await.unwrap();
    assert_eq!(a.estado, EstadoEntrega::Enviado);
    assert_eq!(a.intentos, 2);
    assert!(a.enviado_en.is_some());
    assert!(b.worker.marcar_correo_enviado(id).await.is_err());
    // Ni siquiera con SQL directo (disparador).
    let mut c = b.conexion_admin().await;
    let r = sqlx::query(
        "UPDATE fe.entregas SET estado = 'enviando', enviado_en = NULL WHERE documento_id = $1",
    )
    .bind(id)
    .execute(&mut c)
    .await;
    assert!(r.is_err());
    // fe_api ve el estado (sin message_id).
    assert_eq!(
        b.api.estado_entrega(id).await.unwrap(),
        Some(EstadoEntrega::Enviado)
    );
    assert_eq!(b.api.estado_entrega(id2).await.unwrap(), None);
    // Message-ID único por documento.
    assert!(iniciar(t2.clone(), mid.clone()).await.is_err());
    // Fencing: con el lease vencido o de otro worker no se inicia el envío.
    sqlx::query("UPDATE fe.outbox SET bloqueado_hasta = now() - interval '1 second' WHERE id = $1")
        .bind(t2.id)
        .execute(&mut c)
        .await
        .unwrap();
    assert!(matches!(
        iniciar(t2, format!("<{id2}@fe.example.com>")).await,
        Err(fe_store::ErrorStore::LeasePerdido)
    ));
    assert_eq!(b.worker.entrega(id2).await.unwrap(), None);
}

#[tokio::test]
async fn renovar_lease_solo_al_duenio_vigente() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    crear_documento(&b.api, e).await;
    let t = b
        .worker
        .reclamar_outbox("w1", 1, Duration::from_millis(1500))
        .await
        .unwrap()
        .remove(0);
    // Renovado varias veces: sigue siendo de w1 más allá del lease inicial.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(700)).await;
        b.worker
            .renovar_lease(t.id, "w1", Duration::from_millis(1500))
            .await
            .unwrap();
    }
    assert!(
        b.worker
            .reclamar_outbox("w2", 1, Duration::from_secs(5))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        b.worker
            .renovar_lease(t.id, "w2", Duration::from_secs(5))
            .await,
        Err(ErrorStore::LeasePerdido)
    ));
    // Vencido: no se recupera; otro worker lo toma.
    tokio::time::sleep(Duration::from_millis(1700)).await;
    assert!(matches!(
        b.worker
            .renovar_lease(t.id, "w1", Duration::from_secs(5))
            .await,
        Err(ErrorStore::LeasePerdido)
    ));
    assert_eq!(
        b.worker
            .reclamar_outbox("w2", 1, Duration::from_secs(5))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn fallidos_visibles_reencolables_y_racha_de_no_encontrado() {
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let id = crear_documento(&b.api, e).await;
    let t = b
        .worker
        .reclamar_outbox("w1", 1, Duration::from_secs(60))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(t.documento_id, Some(id));
    // Racha de "no encontrado": suma con fencing y se reinicia.
    assert_eq!(b.worker.sumar_no_encontrado(t.id, "w1").await.unwrap(), 1);
    assert_eq!(b.worker.sumar_no_encontrado(t.id, "w1").await.unwrap(), 2);
    assert!(matches!(
        b.worker.sumar_no_encontrado(t.id, "otro").await,
        Err(fe_store::ErrorStore::LeasePerdido)
    ));
    b.worker.reiniciar_no_encontrado(t.id, "w1").await.unwrap();
    assert_eq!(b.worker.no_encontrado_seguidos(t.id).await.unwrap(), 0);
    // Error no reintentable: fallido de inmediato (solo el dueño).
    assert!(b.worker.fallar_outbox(t.id, "otro", "x").await.is_err());
    b.worker
        .fallar_outbox(t.id, "w1", "correo-invalido-destinatario")
        .await
        .unwrap();
    assert_eq!(
        b.worker.fallidos_por_evento().await.unwrap(),
        vec![(fe_store::EventoOutbox::EnviarDian, 1)]
    );
    let l = b.worker.listar_fallidos(10).await.unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, t.id);
    assert_eq!(
        l[0].ultimo_error.as_deref(),
        Some("correo-invalido-destinatario")
    );
    assert!(
        b.worker
            .reclamar_outbox("w2", 10, Duration::from_secs(60))
            .await
            .unwrap()
            .is_empty()
    );
    // Reencolar: auditado, sin intentos, disponible ya.
    let antes = b
        .worker
        .reencolar_outbox(t.id, "operador-prueba")
        .await
        .unwrap();
    assert_eq!(antes.intentos, 1);
    assert!(b.worker.fallidos_por_evento().await.unwrap().is_empty());
    assert!(matches!(
        b.worker.reencolar_outbox(t.id, "operador-prueba").await,
        Err(fe_store::ErrorStore::NoEncontrado)
    ));
    let t2 = b
        .worker
        .reclamar_outbox("w2", 10, Duration::from_secs(60))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!((t2.id, t2.intento), (t.id, 1));
    let auditados: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auditoria WHERE entidad_id = $1 AND tipo = 'outbox.reencolado'",
    )
    .bind(id)
    .fetch_one(b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(auditados, 1);
    // Emisión + reencolado, encadenados.
    assert_eq!(verificar_cadena(b.api.pool(), e).await.unwrap().eventos, 2);
    // Apagado ordenado: se suelta el lease y otro lo toma enseguida.
    assert!(!b.worker.liberar_lease(t2.id, "otro").await.unwrap());
    assert!(b.worker.liberar_lease(t2.id, "w2").await.unwrap());
    let t3 = b
        .worker
        .reclamar_outbox("w3", 10, Duration::from_secs(60))
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(t3.id, t.id);
}

/// Migración `20261221000001_radian`: recibidos y eventos con el emisor del
/// trabajo en el outbox (trigger), un solo evento vigente por tipo
/// (LGC01), máquina de estados e inmutabilidad en la base, y el rol de la
/// API sin `UPDATE` sobre estas tablas.
#[tokio::test]
async fn radian_invariantes_en_la_base() {
    use fe_domain::radian::TipoEvento;
    use fe_store::radian::{
        Direccion, EstadoRecibido, NuevoDocumentoRecibido, NuevoEventoRadian, Objetivo,
    };
    use secrecy::ExposeSecret as _;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 100).await;
    let pii = clave_pii();
    let rid = Uuid::new_v4();
    let cufe = cufe_ficticio();
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    em.registrar_recibido(&NuevoDocumentoRecibido {
        id: rid,
        cufe: cufe.clone(),
        numero: "FP1".into(),
        tipo_documento: "01".into(),
        ambiente: 2,
        nit_proveedor: "900108281".into(),
        tipo_doc_proveedor: "31".into(),
        tipo_org_proveedor: 1,
        razon_social_cifrada: fe_store::radian::cifrar_razon_social(
            &pii,
            e,
            "900108281",
            "Proveedor Ficticio",
        )
        .unwrap(),
        clave_version: 1,
        emitida_en: time::OffsetDateTime::now_utc(),
        forma_pago: Some("2".into()),
        moneda: "COP".into(),
        valor_total: Decimal::new(11_900, 2),
        llave_attached: format!("pruebas/recibidos/{rid}/ad.xml"),
        sha256_attached: [1; 32],
        llave_xml: format!("pruebas/recibidos/{rid}/fv.xml"),
        sha256_xml: [2; 32],
    })
    .await
    .unwrap();
    let evento = |n: &str, tipo| NuevoEventoRadian {
        id: Uuid::new_v4(),
        direccion: Direccion::Emitido,
        documento_id: None,
        recibido_id: Some(rid),
        tipo,
        numero: n.into(),
        cude: cufe_ficticio(),
        emitido_en: time::OffsetDateTime::now_utc(),
        concepto: None,
        llave_xml: format!("pruebas/eventos/{n}.xml"),
        sha256_xml: [3; 32],
    };
    // Número de evento: sentencia autónoma (fuera de la transacción).
    let n1 = b.api.reservar_numero_evento(e).await.unwrap();
    let n2 = b.api.reservar_numero_evento(e).await.unwrap();
    assert_eq!((n1.as_str(), n2.as_str()), ("EV1", "EV2"));
    let e030 = evento(&n1, TipoEvento::Acuse);
    em.registrar_evento(&e030).await.unwrap();
    assert!(
        em.historial_bloqueado(Objetivo::Recibido(rid))
            .await
            .unwrap()
            .len()
            == 1
    );
    em.confirmar().await.unwrap();

    // Un segundo 030 vigente: único (LGC01).
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let otro = evento("EV9", TipoEvento::Acuse);
    assert!(matches!(
        em.registrar_evento(&otro).await,
        Err(ErrorStore::Duplicado(_))
    ));
    drop(em);
    // 031 sin concepto: CHECK.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    assert!(
        em.registrar_evento(&evento("EV8", TipoEvento::Reclamo))
            .await
            .is_err()
    );
    drop(em);

    // Outbox: validar_recibido y enviar_evento con el emisor puesto por el
    // trigger (el INSERT no lo trae).
    let filas: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT evento, emisor_id FROM fe.outbox
          WHERE recibido_id = $1 OR evento_radian_id = $2 ORDER BY id",
    )
    .bind(rid)
    .bind(e030.id)
    .fetch_all(b.migrador.pool())
    .await
    .unwrap();
    assert_eq!(
        filas,
        vec![
            ("validar_recibido".to_owned(), e),
            ("enviar_evento".to_owned(), e)
        ]
    );
    // Lecturas por la API.
    let d = b.api.documento_recibido(e, rid).await.unwrap().unwrap();
    assert_eq!(d.estado, EstadoRecibido::Recibido);
    assert_eq!(
        fe_store::radian::razon_social_proveedor(&pii, &d)
            .unwrap()
            .expose_secret(),
        "Proveedor Ficticio"
    );
    assert!(
        b.api
            .documento_recibido(Uuid::new_v4(), rid)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(b.api.eventos_de_recibido(rid).await.unwrap().len(), 1);

    // Máquina de estados e inmutabilidad (incluso como administrador).
    let mut c = b.conexion_admin().await;
    for sql in [
        format!(
            "UPDATE fe.eventos_radian SET estado = 'aceptado' WHERE id = '{}'",
            e030.id
        ),
        format!(
            "UPDATE fe.eventos_radian SET cude = '{}' WHERE id = '{}'",
            cufe_ficticio(),
            e030.id
        ),
        format!("UPDATE fe.outbox SET recibido_id = NULL WHERE recibido_id = '{rid}'"),
        // El consecutivo de eventos solo avanza.
        format!("UPDATE fe.consecutivos_evento SET ultimo = 1 WHERE emisor_id = '{e}'"),
        // AAD05: 1-50 caracteres.
        format!(
            "UPDATE fe.eventos_radian SET numero = '{}' WHERE id = '{}'",
            "N".repeat(51),
            e030.id
        ),
    ] {
        assert!(
            sqlx::raw_sql(AssertSqlSafe(sql.as_str()))
                .execute(&mut c)
                .await
                .is_err(),
            "{sql}"
        );
    }
    sqlx::raw_sql(AssertSqlSafe(format!(
        "UPDATE fe.eventos_radian SET estado = 'enviado' WHERE id = '{}'",
        e030.id
    )))
    .execute(&mut c)
    .await
    .unwrap();
    // Nombre del archivo (§6.5.7): una vez, con el consecutivo `ar`, y se
    // reutiliza; inmutable después. El AR de la DIAN: su SHA-256 también.
    let armar = |c: u32| Some(format!("ar09001082810002600{c:06X}.xml"));
    let n = b
        .worker
        .nombre_archivo_evento(e030.id, 2026, armar)
        .await
        .unwrap();
    assert_eq!(n, "ar09001082810002600000001.xml");
    let n2 = b
        .worker
        .nombre_archivo_evento(e030.id, 2026, |_| {
            Some("ar09001082810002600FFFFFF.xml".into())
        })
        .await
        .unwrap();
    assert_eq!(n2, n);
    sqlx::raw_sql(AssertSqlSafe(format!(
        "UPDATE fe.eventos_radian SET llave_ar = 'pruebas/ar.xml', sha256_ar = '\\x{}'::bytea WHERE id = '{}'",
        "11".repeat(32),
        e030.id
    )))
    .execute(&mut c)
    .await
    .unwrap();
    for sql in [
        format!(
            "UPDATE fe.eventos_radian SET archivo_nombre = 'ar09001082810002600000002.xml' WHERE id = '{}'",
            e030.id
        ),
        format!(
            "UPDATE fe.eventos_radian SET sha256_ar = '\\x{}'::bytea WHERE id = '{}'",
            "22".repeat(32),
            e030.id
        ),
    ] {
        assert!(
            sqlx::raw_sql(AssertSqlSafe(sql.as_str()))
                .execute(&mut c)
                .await
                .is_err(),
            "{sql}"
        );
    }
    // La API no actualiza ni borra recibidos ni eventos.
    denegadas(
        &b.api,
        &[
            format!("UPDATE fe.documentos_recibidos SET estado = 'validado' WHERE id = '{rid}'"),
            format!(
                "UPDATE fe.eventos_radian SET estado = 'aceptado' WHERE id = '{}'",
                e030.id
            ),
            format!("DELETE FROM fe.eventos_radian WHERE id = '{}'", e030.id),
            format!("DELETE FROM fe.documentos_recibidos WHERE id = '{rid}'"),
        ],
    )
    .await;
}

/// Documento de `tipo` con `numero` en `em` (sin outbox).
async fn documento_tipo(em: &mut EmisionEnCurso, tipo: &str, numero: NumeroAsignado) -> Uuid {
    let emisor_id = em.emisor_id();
    let adq = em
        .guardar_adquirente(&adquirente(emisor_id, "1020304050"))
        .await
        .unwrap();
    let id = Uuid::new_v4();
    em.registrar_documento(&NuevoDocumento {
        id,
        clase: ClaseDocumento::Factura,
        tipo_documento: tipo.into(),
        numero,
        cufe: cufe_ficticio(),
        estado: EstadoDocumento::Firmado,
        emitido_en: time::OffsetDateTime::now_utc(),
        moneda: "COP".into(),
        valor_bruto: Decimal::ONE,
        base_imponible: Decimal::ONE,
        valor_impuestos: Decimal::ZERO,
        valor_total: Decimal::ONE,
        adquirente_id: adq,
        referencia_id: None,
    })
    .await
    .unwrap();
    id
}

/// Fase 6B: los rangos normal y de contingencia no se mezclan (en la
/// aplicación y en la base), una 03 exige periodo abierto, lo retenido no
/// se reclama hasta el restablecimiento y se libera en orden, y el resumen
/// cuenta los plazos (también vencidos).
#[tokio::test]
async fn contingencia_rangos_periodos_retencion_y_plazo() {
    use fe_store::contingencia::OrigenContingencia;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    b.rango_contingencia(e, "CONT", 1, 10).await;
    let s = &b.api;
    let sql = |r: Result<Uuid, ErrorStore>| r.unwrap_err().sqlstate();

    // Cada numeración por su lado.
    let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
    let c1 = em
        .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
        .await
        .unwrap();
    assert_eq!(c1.numero, "CONT1");
    let n1 = em
        .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), false)
        .await
        .unwrap();
    assert_eq!(n1.numero, "SETP1");
    // Ni con el prefijo del otro rango.
    assert!(
        em.asignar_numero_en(ClaseDocumento::Factura, Some("CONT"), hoy(), false)
            .await
            .is_err()
    );
    drop(em);

    // La base rechaza el tipo 01 con número de contingencia y el 03 con el
    // normal (aunque la aplicación se equivoque).
    for (tipo, contingencia) in [("01", true), ("03", false)] {
        let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
        let n = em
            .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), contingencia)
            .await
            .unwrap();
        let adq = em
            .guardar_adquirente(&adquirente(e, "1020304050"))
            .await
            .unwrap();
        let r = em
            .registrar_documento(&NuevoDocumento {
                id: Uuid::new_v4(),
                clase: ClaseDocumento::Factura,
                tipo_documento: tipo.into(),
                numero: n,
                cufe: cufe_ficticio(),
                estado: EstadoDocumento::Firmado,
                emitido_en: time::OffsetDateTime::now_utc(),
                moneda: "COP".into(),
                valor_bruto: Decimal::ONE,
                base_imponible: Decimal::ONE,
                valor_impuestos: Decimal::ZERO,
                valor_total: Decimal::ONE,
                adquirente_id: adq,
                referencia_id: None,
            })
            .await
            .map(|()| Uuid::nil());
        assert_eq!(sql(r).as_deref(), Some("23514"), "tipo {tipo}");
    }

    // Una 03 sin periodo: falla al confirmar (trigger diferido).
    let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
    let n = em
        .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
        .await
        .unwrap();
    documento_tipo(&mut em, "03", n).await;
    let err = em.confirmar().await.unwrap_err();
    assert_eq!(err.sqlstate().as_deref(), Some("23514"));

    // Activar: idempotente (un solo periodo abierto por emisor).
    let (p, nuevo) = s
        .activar_contingencia(e, OrigenContingencia::Manual, "falla-firmador", "ops")
        .await
        .unwrap();
    assert!(nuevo && p.abierto() && p.plazo_hasta().is_none());
    let (p2, nuevo2) = s
        .activar_contingencia(e, OrigenContingencia::Manual, "otra", "ops")
        .await
        .unwrap();
    assert!(!nuevo2);
    assert_eq!(p2.id, p.id);

    // Dos facturas 03 retenidas, con su entrega de talonario inmediata.
    let mut ids = Vec::new();
    for _ in 0..2 {
        let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
        assert_eq!(em.bloquear_periodo_abierto().await.unwrap(), Some(p.id));
        let n = em
            .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
            .await
            .unwrap();
        let id = documento_tipo(&mut em, "03", n).await;
        em.registrar_en_contingencia(id, p.id).await.unwrap();
        em.encolar_retenido(id, EventoOutbox::EnviarDian)
            .await
            .unwrap();
        em.encolar(id, EventoOutbox::EntregarContingencia)
            .await
            .unwrap();
        em.confirmar().await.unwrap();
        ids.push(id);
    }
    let w = &b.worker;
    let aviso = Duration::from_secs(12 * 3600);
    let r = w.resumen_contingencia(Some(e), aviso).await.unwrap();
    assert_eq!((r.periodos_abiertos, r.retenidos, r.en_plazo), (1, 2, 0));
    assert_eq!(
        w.liberar_contingencia().await.unwrap(),
        0,
        "periodo abierto"
    );
    let reclamados = w
        .reclamar_outbox("w1", 10, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(
        reclamados
            .iter()
            .all(|t| t.evento == EventoOutbox::EntregarContingencia),
        "solo la entrega del talonario; el envío a la DIAN está retenido"
    );
    assert_eq!(reclamados.len(), 2);
    for t in &reclamados {
        w.abrir_trabajo(t, "w1")
            .await
            .unwrap()
            .completar(&[])
            .await
            .unwrap();
    }

    // Restablecer y liberar: salen en orden de emisión.
    let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
    let cerrado = em.restablecer_contingencia("ops").await.unwrap().unwrap();
    em.confirmar().await.unwrap();
    assert!(!cerrado.abierto());
    let limite = cerrado.plazo_hasta().unwrap();
    assert_eq!(
        limite - cerrado.restablecido_en.unwrap(),
        time::Duration::hours(48)
    );
    // Un periodo cerrado no admite documentos ni se reabre.
    let mut em = s.iniciar_emision_sin_llave(e).await.unwrap();
    assert_eq!(em.bloquear_periodo_abierto().await.unwrap(), None);
    assert!(em.restablecer_contingencia("ops").await.unwrap().is_none());
    let n = em
        .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
        .await
        .unwrap();
    let tardio = documento_tipo(&mut em, "03", n).await;
    let err = em
        .registrar_en_contingencia(tardio, p.id)
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate().as_deref(), Some("23514"));
    drop(em);
    let err = sqlx::query("UPDATE periodos_contingencia SET restablecido_en = now() WHERE id = $1")
        .bind(p.id)
        .execute(s.pool())
        .await
        .unwrap_err();
    assert_eq!(ErrorStore::from(err).sqlstate().as_deref(), Some("23514"));

    let r = w.resumen_contingencia(Some(e), aviso).await.unwrap();
    assert_eq!(
        (r.periodos_abiertos, r.retenidos, r.en_plazo, r.vencidos),
        (0, 0, 2, 0)
    );
    assert_eq!(w.liberar_contingencia().await.unwrap(), 2);
    assert_eq!(w.liberar_contingencia().await.unwrap(), 0, "idempotente");
    let reclamados = w
        .reclamar_outbox("w1", 10, Duration::from_secs(30))
        .await
        .unwrap();
    let orden: Vec<Uuid> = reclamados.iter().filter_map(|t| t.documento_id).collect();
    assert_eq!(orden, ids, "en orden de emisión");
    assert!(
        reclamados
            .iter()
            .all(|t| t.evento == EventoOutbox::EnviarDian)
    );

    // Plazo vencido (se simula moviendo el restablecimiento 49 h atrás,
    // como superusuario sin triggers en esta sesión).
    let mut admin = b.conexion_admin().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         UPDATE periodos_contingencia SET iniciado_en = now() - interval '50 hours',
                restablecido_en = now() - interval '49 hours'
          WHERE id = '{}';
         SET session_replication_role = origin;",
        p.id
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let r = w.resumen_contingencia(Some(e), aviso).await.unwrap();
    assert_eq!((r.en_plazo, r.por_vencer, r.vencidos), (0, 0, 2));
    assert!(r.proximo_limite.unwrap() < time::OffsetDateTime::now_utc());
    // 40 h atrás: quedan 8 h, "por vencer" con un aviso de 12 h.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         UPDATE periodos_contingencia SET iniciado_en = now() - interval '41 hours',
                restablecido_en = now() - interval '40 hours'
          WHERE id = '{}';
         SET session_replication_role = origin;",
        p.id
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let r = w.resumen_contingencia(Some(e), aviso).await.unwrap();
    assert_eq!((r.en_plazo, r.por_vencer, r.vencidos), (2, 2, 0));
    // Aceptadas: ya no cuentan.
    for id in &ids {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET session_replication_role = replica;
             UPDATE documentos SET estado = 'aceptado' WHERE id = '{id}';
             SET session_replication_role = origin;"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
    }
    let r = w.resumen_contingencia(Some(e), aviso).await.unwrap();
    assert_eq!((r.en_plazo, r.vencidos, r.proximo_limite), (0, 0, None));
}

/// Sin un rango de contingencia utilizable no se abre el periodo (dejaría
/// al emisor sin facturar): ni a mano ni en la activación automática.
#[tokio::test]
async fn contingencia_exige_rango_utilizable() {
    use fe_store::contingencia::OrigenContingencia;
    let b = con_bd!();
    let (sin, _) = emisor_con_rango(&b, 1, 10).await;
    let (con, _) = emisor_con_rango(&b, 1, 10).await;
    b.rango_contingencia(con, "CONT", 1, 10).await;
    let err = b
        .api
        .activar_contingencia(sin, OrigenContingencia::Manual, "sin-conexion", "ops")
        .await
        .unwrap_err();
    assert!(
        matches!(err, ErrorStore::SinRangoVigente(ClaseDocumento::Factura)),
        "{err}"
    );
    assert!(b.api.periodo_abierto(sin).await.unwrap().is_none());

    assert_eq!(b.worker.emisores_sin_rango_contingencia().await.unwrap(), 1);
    let nuevos = b
        .worker
        .activar_contingencia_automatica("circuito-dian-abierto", "fe-worker")
        .await
        .unwrap();
    assert_eq!(
        nuevos.iter().map(|p| p.emisor_id).collect::<Vec<_>>(),
        vec![con]
    );
    assert!(b.api.periodo_abierto(sin).await.unwrap().is_none());

    // Con el periodo ya abierto, repetir es idempotente aunque el rango se
    // agote después.
    let mut admin = b.conexion_admin().await;
    sqlx::query(
        "UPDATE rangos_numeracion SET activo = false WHERE emisor_id = $1 AND contingencia",
    )
    .bind(con)
    .execute(&mut admin)
    .await
    .unwrap();
    let (p, nuevo) = b
        .api
        .activar_contingencia(con, OrigenContingencia::Manual, "sin-conexion", "ops")
        .await
        .unwrap();
    assert!(!nuevo && p.abierto());
}

/// Una 03 rechazada por la DIAN no desaparece del resumen.
#[tokio::test]
async fn contingencia_cuenta_los_rechazados() {
    use fe_store::contingencia::OrigenContingencia;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    b.rango_contingencia(e, "CONT", 1, 10).await;
    let (p, _) = b
        .api
        .activar_contingencia(e, OrigenContingencia::Manual, "sin-conexion", "ops")
        .await
        .unwrap();
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    assert_eq!(em.bloquear_periodo_abierto().await.unwrap(), Some(p.id));
    let n = em
        .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
        .await
        .unwrap();
    let id = documento_tipo(&mut em, "03", n).await;
    em.registrar_en_contingencia(id, p.id).await.unwrap();
    em.confirmar().await.unwrap();
    let mut admin = b.conexion_admin().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         UPDATE documentos SET estado = 'rechazado' WHERE id = '{id}';
         SET session_replication_role = origin;"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let r = b
        .worker
        .resumen_contingencia(Some(e), Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!((r.retenidos, r.vencidos, r.rechazados), (0, 0, 1));
}

/// La base solo admite volver a transcribir una 03 **rechazada**, una vez y
/// con el talonario original de su cadena; sin eso, el periodo tiene que
/// estar abierto.
#[tokio::test]
async fn solo_se_vuelve_a_transcribir_una_03_rechazada() {
    use fe_store::contingencia::OrigenContingencia;
    async fn nueva_03(em: &mut fe_store::EmisionEnCurso) -> uuid::Uuid {
        let n = em
            .asignar_numero_en(ClaseDocumento::Factura, None, hoy(), true)
            .await
            .unwrap();
        documento_tipo(em, "03", n).await
    }
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    b.rango_contingencia(e, "CONT", 1, 10).await;
    let (p, _) = b
        .api
        .activar_contingencia(e, OrigenContingencia::Manual, "sin-conexion", "ops")
        .await
        .unwrap();
    let mut ids = Vec::new();
    for _ in 0..2 {
        let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
        let id = nueva_03(&mut em).await;
        em.registrar_en_contingencia(id, p.id).await.unwrap();
        em.confirmar().await.unwrap();
        ids.push(id);
    }
    let (rechazada, firmada) = (ids[0], ids[1]);
    let mut admin = b.conexion_admin().await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         UPDATE documentos SET estado = 'rechazado' WHERE id = '{rechazada}';
         SET session_replication_role = origin;
         UPDATE periodos_contingencia SET restablecido_en = now(), restablecido_por = 'ops';"
    )))
    .execute(&mut admin)
    .await
    .unwrap();

    // Sin corregir, la rechazada cuenta en el plazo.
    let r = b
        .worker
        .resumen_contingencia(Some(e), Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!((r.en_plazo, r.rechazados), (2, 1));
    // Otro emisor no la ve.
    let ajeno = b.emisor("800197268", serde_json::json!({})).await;
    let mut em = b.api.iniciar_emision_sin_llave(ajeno).await.unwrap();
    assert!(em.transcripcion_previa(rechazada).await.unwrap().is_none());
    drop(em);

    // Periodo cerrado y sin reemplazar nada.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let id = nueva_03(&mut em).await;
    assert!(em.registrar_en_contingencia(id, p.id).await.is_err());
    drop(em);
    // Una que no está rechazada.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let previa = em.transcripcion_previa(firmada).await.unwrap().unwrap();
    let id = nueva_03(&mut em).await;
    assert!(
        em.registrar_transcripcion(id, firmada, &previa)
            .await
            .is_err()
    );
    drop(em);
    // Con el talonario de otra factura.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let mut previa = em.transcripcion_previa(rechazada).await.unwrap().unwrap();
    previa.talonario_id = firmada;
    let id = nueva_03(&mut em).await;
    assert!(
        em.registrar_transcripcion(id, rechazada, &previa)
            .await
            .is_err()
    );
    drop(em);

    // La válida, y no dos veces.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let previa = em.transcripcion_previa(rechazada).await.unwrap().unwrap();
    assert_eq!(previa.talonario_id, rechazada);
    let id = nueva_03(&mut em).await;
    assert!(
        em.registrar_transcripcion(id, rechazada, &previa)
            .await
            .unwrap()
    );
    em.confirmar().await.unwrap();
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    let otra = nueva_03(&mut em).await;
    assert!(
        !em.registrar_transcripcion(otra, rechazada, &previa)
            .await
            .unwrap()
    );
    drop(em);
    assert_eq!(
        b.api.cadena_transcripcion(rechazada).await.unwrap(),
        (None, Some(id))
    );
    let r = b
        .worker
        .resumen_contingencia(Some(e), Duration::from_secs(3600))
        .await
        .unwrap();
    assert_eq!((r.rechazados, r.rechazos), (0, 1));
    assert_eq!(r.en_plazo, 2, "la firmada y la nueva");
}

/// Filas de `tabla` leídas sin pasar por `indice` desde la creación de la
/// base. `minimo`: lecturas por `indice` que solo se alcanzan con todas las
/// rondas publicadas. `w` debe tener una sola sesión: publica sus
/// contadores antes de cerrarse.
async fn filas_fuera_de(
    w: Store,
    admin: &mut PgConnection,
    tabla: &str,
    indice: &str,
    minimo: i64,
) -> i64 {
    // El volcado ocurre al terminar la sentencia siguiente a la que lo pide.
    for _ in 0..2 {
        sqlx::query("SELECT pg_stat_force_next_flush()")
            .execute(w.pool())
            .await
            .unwrap();
    }
    w.pool().close().await;
    let (usadas, otras): (i64, i64) = sqlx::query_as(
        "SELECT coalesce(sum(idx_tup_read) FILTER (WHERE indexrelname = $2), 0)::bigint,
                coalesce(sum(idx_tup_read) FILTER (WHERE indexrelname <> $2), 0)::bigint
                + (SELECT seq_tup_read FROM pg_stat_user_tables WHERE relname = $1)
           FROM pg_stat_user_indexes WHERE relname = $1",
    )
    .bind(tabla)
    .bind(indice)
    .fetch_one(admin)
    .await
    .unwrap();
    assert!(
        usadas >= minimo,
        "{indice} casi sin uso ({usadas}): otro plan o contadores sin publicar"
    );
    otras
}

/// Sin autovacuum: un `ANALYZE` a mitad de la prueba cambiaría los planes.
async fn sin_autovacuum(admin: &mut PgConnection, tabla: &str) {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER TABLE {tabla} SET (autovacuum_enabled = off)"
    )))
    .execute(admin)
    .await
    .unwrap();
}

/// Las operaciones por `id` usan la llave primaria aunque la sesión las haya
/// preparado con el outbox vacío y sin estadísticas (base nueva): con otro
/// plan, cada una recorría un índice parcial con todos los pendientes.
#[tokio::test]
async fn outbox_por_id_no_recorre_los_pendientes() {
    const PENDIENTES: i64 = 5_000;
    const LEASE: Duration = Duration::from_secs(60);
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let mut admin = b.conexion_admin().await;
    sin_autovacuum(&mut admin, "outbox").await;
    // Una sola sesión: la que guarda los planes.
    let mut cfg = b.cfg_worker.clone();
    cfg.pool_max = 1;
    let w = Store::nuevo(cfg.conectar().await.unwrap());

    for n in [8, PENDIENTES] {
        // Sin documentos detrás: solo interesa el outbox.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET session_replication_role = replica;
             INSERT INTO outbox (documento_id, emisor_id, evento)
             SELECT gen_random_uuid(), '{e}', 'enviar_dian' FROM generate_series(1, {n});
             SET session_replication_role = origin;"
        )))
        .execute(&mut admin)
        .await
        .unwrap();
        for _ in 0..8 {
            let t = w.reclamar_outbox("w", 1, LEASE).await.unwrap().remove(0);
            w.renovar_lease(t.id, "w", LEASE).await.unwrap();
            let tx = w.abrir_trabajo(&t, "w").await.unwrap();
            tx.completar(&[]).await.unwrap();
        }
    }
    let leidas = filas_fuera_de(w, &mut admin, "outbox", "outbox_pkey", 40).await;
    assert!(
        leidas < PENDIENTES,
        "{leidas} filas leídas fuera de la llave primaria"
    );
}

/// Documentos `desde..=hasta` con `id` igual al consecutivo, sin triggers ni
/// llaves foráneas.
async fn documentos_minimos(admin: &mut PgConnection, e: Uuid, desde: i64, hasta: i64) {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         INSERT INTO documentos (id, emisor_id, rango_id, clase, tipo_documento, prefijo,
                consecutivo, numero, cufe, estado, emitido_en, moneda, valor_bruto,
                base_imponible, valor_impuestos, valor_total, adquirente_id)
         SELECT lpad(to_hex(n), 32, '0')::uuid, '{e}', '{e}', 'factura', '01', 'P', n, 'P' || n,
                lpad(to_hex(n), 96, '0'), 'firmado', now(), 'COP', 1, 1, 0, 1, '{e}'
           FROM generate_series({desde}, {hasta}) n;
         SET session_replication_role = origin;"
    )))
    .execute(admin)
    .await
    .unwrap();
}

/// Lo mismo con los documentos: buscar por `id` y emisor, o cambiar el
/// estado, no recorre los demás documentos del emisor.
#[tokio::test]
async fn documento_por_id_no_recorre_los_del_emisor() {
    const DOCUMENTOS: i64 = 5_000;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10_000).await;
    let mut admin = b.conexion_admin().await;
    sin_autovacuum(&mut admin, "documentos").await;
    let mut cfg = b.cfg_worker.clone();
    cfg.pool_max = 1;
    let w = Store::nuevo(cfg.conectar().await.unwrap());

    for (desde, hasta) in [(1, 8), (9, DOCUMENTOS)] {
        documentos_minimos(&mut admin, e, desde, hasta).await;
        for n in (hasta - 7)..=hasta {
            let id = Uuid::from_u128(u128::try_from(n).unwrap());
            assert!(w.documento(e, id).await.unwrap().is_some());
            // El alcance por emisor se mantiene.
            assert!(w.documento(Uuid::new_v4(), id).await.unwrap().is_none());
            w.transicionar(
                e,
                id,
                EstadoDocumento::Firmado,
                EstadoDocumento::Enviado,
                None,
            )
            .await
            .unwrap();
        }
    }
    let leidas = filas_fuera_de(w, &mut admin, "documentos", "documentos_pkey", 40).await;
    assert!(
        leidas < DOCUMENTOS,
        "{leidas} filas leídas fuera de la llave primaria"
    );
}

/// Los triggers que comprueban el emisor del documento (contingencia y
/// RADIAN) tampoco recorren sus demás documentos con un plan guardado.
#[tokio::test]
async fn triggers_de_emisor_no_recorren_sus_documentos() {
    const DOCUMENTOS: i64 = 5_000;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    b.rango_contingencia(e, "CONT", 1, 10).await;
    let (p, _) = b
        .api
        .activar_contingencia(
            e,
            fe_store::contingencia::OrigenContingencia::Manual,
            "sin-conexion",
            "ops",
        )
        .await
        .unwrap();
    let mut admin = b.conexion_admin().await;
    sin_autovacuum(&mut admin, "documentos").await;
    // La sesión que inserta es otra: cambiar `session_replication_role`
    // descarta los planes guardados.
    let mut cfg = b.admin.clone();
    cfg.pool_max = 1;
    let w = Store::nuevo(cfg.conectar().await.unwrap());

    for (desde, hasta) in [(1, 8), (9, DOCUMENTOS)] {
        documentos_minimos(&mut admin, e, desde, hasta).await;
        for n in (hasta - 7)..=hasta {
            let id = Uuid::from_u128(u128::try_from(n).unwrap());
            sqlx::query(
                "INSERT INTO documentos_contingencia (documento_id, periodo_id, emisor_id)
                 VALUES ($1, $2, $3)",
            )
            .bind(id)
            .bind(p.id)
            .bind(e)
            .execute(w.pool())
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO eventos_radian (id, emisor_id, direccion, documento_id, tipo, numero,
                        cude, emitido_en, estado, llave_xml, sha256_xml)
                 VALUES ($1, $2, 'recibido', $1, '032', 'E' || $3, lpad(to_hex($3), 96, '0'),
                        now(), 'registrado', 'x/' || $3, decode(repeat('00', 32), 'hex'))",
            )
            .bind(id)
            .bind(e)
            .bind(n)
            .execute(w.pool())
            .await
            .unwrap();
        }
    }
    // El alcance por emisor se mantiene en los dos.
    let otro = b.emisor(&nit_aleatorio(), serde_json::json!({})).await;
    let id = Uuid::from_u128(100);
    // Una factura recibida por `e` (mínima, sin llaves foráneas).
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         INSERT INTO documentos_recibidos (id, emisor_id, cufe, numero, tipo_documento, ambiente,
                nit_proveedor, tipo_doc_proveedor, tipo_org_proveedor, razon_social_cifrada,
                clave_version, emitida_en, moneda, valor_total, llave_attached, sha256_attached,
                llave_xml, sha256_xml)
         VALUES ('{id}', '{e}', repeat('b', 96), 'R1', '01', 2, '900000001', '31', 1, 'x', 1,
                now(), 'COP', 1, 'r/ad', decode(repeat('00', 32), 'hex'), 'r/xml',
                decode(repeat('00', 32), 'hex'));
         SET session_replication_role = origin;"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let recibido = |emisor: Uuid, n: &str| {
        format!(
            "INSERT INTO eventos_radian (id, emisor_id, direccion, recibido_id, tipo, numero,
                    cude, emitido_en, estado, llave_xml, sha256_xml)
             VALUES (gen_random_uuid(), '{emisor}', 'emitido', '{id}', '030', '{n}',
                    repeat('c', 96), now(), 'firmado', 'y/{n}', decode(repeat('00', 32), 'hex'))"
        )
    };
    sqlx::raw_sql(AssertSqlSafe(recibido(e, "PROPIO")))
        .execute(w.pool())
        .await
        .unwrap();
    for sql in [
        recibido(otro, "AJENO"),
        format!(
            "INSERT INTO documentos_contingencia (documento_id, periodo_id, emisor_id)
             VALUES ('{id}', '{}', '{otro}')",
            p.id
        ),
        format!(
            "INSERT INTO eventos_radian (id, emisor_id, direccion, documento_id, tipo, numero,
                    cude, emitido_en, estado, llave_xml, sha256_xml)
             VALUES ('{id}', '{otro}', 'recibido', '{id}', '032', 'X', repeat('a', 96),
                    now(), 'registrado', 'x/otro', decode(repeat('00', 32), 'hex'))"
        ),
    ] {
        let r = sqlx::raw_sql(AssertSqlSafe(sql)).execute(w.pool()).await;
        let m = r.unwrap_err().to_string();
        assert!(m.contains("de otro emisor"), "{m}");
    }
    let leidas = filas_fuera_de(w, &mut admin, "documentos", "documentos_pkey", 40).await;
    assert!(
        leidas < DOCUMENTOS,
        "{leidas} filas leídas fuera de la llave primaria"
    );
}

/// El estado de entrega (`GET /v1/documentos/{id}`) no recorre el outbox,
/// que conserva los eventos completados.
#[tokio::test]
async fn estado_de_entrega_no_recorre_el_outbox() {
    const DOCUMENTOS: i64 = 5_000;
    let b = con_bd!();
    let (e, _) = emisor_con_rango(&b, 1, 10).await;
    let mut admin = b.conexion_admin().await;
    sin_autovacuum(&mut admin, "outbox").await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET session_replication_role = replica;
         INSERT INTO outbox (documento_id, emisor_id, evento, completado_en, fallido_en)
         SELECT lpad(to_hex(n), 32, '0')::uuid, '{e}', ev,
                CASE WHEN n % 2 = 0 THEN now() END, CASE WHEN n % 2 = 1 THEN now() END
           FROM generate_series(1, {DOCUMENTOS}) n,
                unnest(ARRAY['enviar_dian', 'entregar_adquirente']) ev;
         SET session_replication_role = origin;"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    let mut cfg = b.cfg_api.clone();
    cfg.pool_max = 1;
    let api = Store::nuevo(cfg.conectar().await.unwrap());
    for n in 1..=20_u128 {
        let r = api
            .estado_entrega_cliente(Uuid::from_u128(n))
            .await
            .unwrap();
        assert_eq!(r, Some(if n % 2 == 1 { "fallida" } else { "pendiente" }));
    }
    let leidas = filas_fuera_de(api, &mut admin, "outbox", "outbox_entrega_documento", 20).await;
    assert!(
        leidas < DOCUMENTOS,
        "{leidas} filas leídas fuera del índice"
    );
}

#[tokio::test]
async fn a_produccion_solo_sin_envios_pendientes() {
    let b = con_bd!();
    let (e, r) = emisor_con_rango(&b, 1, 10).await;
    let nit = b.api.emisor_por_id(e).await.unwrap().unwrap().nit;
    let factura = crear_documento(&b.api, e).await;
    b.migrador.activar_rango(r, false, "x").await.unwrap();
    let x = b.migrador.pasar_a_produccion(&nit, "x").await.unwrap_err();
    assert!(x.to_string().contains("1 envío(s)"), "{x}");
    let x = b.migrador.eliminar_rango(r, "x").await.unwrap_err();
    assert!(x.to_string().contains("ya se usó"), "{x}");
    sqlx::query("UPDATE outbox SET completado_en = now() WHERE emisor_id = $1")
        .bind(e)
        .execute(b.worker.pool())
        .await
        .unwrap();
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    assert!(em.factura_referenciable(factura).await.unwrap().is_some());
    drop(em);
    b.migrador.pasar_a_produccion(&nit, "x").await.unwrap();
    // Una nota de producción no puede referenciar una factura de pruebas.
    let mut em = b.api.iniciar_emision_sin_llave(e).await.unwrap();
    assert!(em.factura_referenciable(factura).await.unwrap().is_none());
}
