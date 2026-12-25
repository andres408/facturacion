//! `fe-api admin` contra Postgres real (ver `fe_store::pruebas`) y la
//! interpretación de sus órdenes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use clap::Parser as _;
use fe_api::admin::{Admin, correr, datos_emisor};
use fe_store::ClaseDocumento;
use fe_store::auditoria::verificar_cadena;
use fe_store::pruebas::{BdPrueba, bd, hoy, nit_aleatorio};
use uuid::Uuid;

fn json(nit: &str, razon: &str) -> String {
    let dv = fe_domain::calcular_dv(nit).unwrap();
    format!(
        r#"{{"tipo_organizacion":"1","identificacion":{{"tipo":"31","numero":"{nit}","dv":{dv}}},
        "razon_social":"{razon}","regimen":"01","responsabilidades":["O-13"],
        "direccion":{{"pais":"CO","departamento":"11","municipio":"11001","linea":"Calle 1 # 2-3"}}}}"#
    )
}

/// Archivo temporal con los datos del emisor.
struct Datos(std::path::PathBuf);
impl Datos {
    fn nuevos(nit: &str, razon: &str) -> Self {
        let r = std::env::temp_dir().join(format!("fe-admin-{}.json", Uuid::new_v4()));
        std::fs::write(&r, json(nit, razon)).unwrap();
        Self(r)
    }
}
impl Drop for Datos {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn orden(texto: &str) -> Result<Admin, clap::Error> {
    Admin::try_parse_from(std::iter::once("admin").chain(texto.split_whitespace()))
}

async fn admin(b: &BdPrueba, texto: &str) -> Result<String, String> {
    correr(&b.migrador, orden(texto).unwrap(), hoy(), "ana").await
}

/// Id del rango en "rango <id> registrado".
fn id(r: Result<String, String>) -> Uuid {
    r.unwrap().split(' ').nth(1).unwrap().parse().unwrap()
}

fn factura(nit: &str, prefijo: &str, desde: i64, hasta: i64) -> String {
    format!(
        "rango crear {nit} --clase factura --prefijo {prefijo} --resolucion 18760000001 \
         --desde {desde} --hasta {hasta} --vigencia-desde 2020-01-01 --vigencia-hasta 2090-01-01 \
         --clave-tecnica-ref rango-1"
    )
}

async fn numerar(b: &BdPrueba, nit: &str, clase: ClaseDocumento) -> Result<String, String> {
    let e = b.api.emisor_por_nit(nit).await.unwrap().unwrap();
    let mut em = b.api.iniciar_emision_sin_llave(e.id).await.unwrap();
    em.asignar_numero(clase, None, hoy())
        .await
        .map(|n| n.numero)
        .map_err(|e| e.to_string())
}

#[test]
fn ordenes_mal_escritas() {
    assert!(orden(&factura("900123456", "FE", 1, 10)).is_ok());
    assert!(orden("rango crear 900123456 --clase nota-credito --prefijo NC").is_ok());
    for mala in [
        "",
        "rango crear 900123456 --clase factura --prefijo FE",
        "rango crear 900123456 --clase nota-credito --prefijo fe",
        "rango crear 900123456 --clase nota-credito --prefijo LARGO",
        "rango crear 900123456 --clase nota-credito --vigencia-hasta 31/12/2030",
        "rango eliminar no-es-un-id",
        "emisor crear --datos - --ambiente otro --secretos-ref software-1",
        "emisor crear --datos - --ambiente pruebas --secretos-ref ../x",
        "emisor actualizar 900123456",
    ] {
        assert!(orden(mala).is_err(), "{mala}");
    }
    // Falta la numeración: el error nombra lo que falta.
    let e = orden("rango crear 900123456 --clase factura")
        .unwrap_err()
        .to_string();
    for falta in ["--resolucion", "--desde", "--hasta", "--vigencia-hasta"] {
        assert!(e.contains(falta), "{falta}: {e}");
    }
}

#[test]
fn datos_del_emisor() {
    let bueno = json("900123456", "Empresa");
    assert_eq!(datos_emisor(&bueno).unwrap().0, "900123456");
    let dv = fe_domain::calcular_dv("900123456").unwrap();
    for (de, a, dice) in [
        (
            format!("\"dv\":{dv}"),
            format!("\"dv\":{}", (dv + 1) % 10),
            "verificación",
        ),
        ("\"regimen\"".into(), "\"regimenn\"".into(), "regimen"),
        (
            "\"linea\"".into(),
            "\"barrio\":\"x\",\"linea\"".into(),
            "direccion.barrio",
        ),
        ("\"11001\"".into(), "\"05001\"".into(), "municipio"),
        ("Empresa".into(), " ".into(), "RegistrationName"),
        (
            format!("\"tipo\":\"31\",\"numero\":\"900123456\",\"dv\":{dv}"),
            "\"tipo\":\"13\",\"numero\":\"1020304050\"".into(),
            "NIT",
        ),
    ] {
        assert!(bueno.contains(&de), "{de}");
        let e = datos_emisor(&bueno.replace(&de, &a)).unwrap_err();
        assert!(
            e.to_lowercase().contains(&dice.to_lowercase()),
            "{dice}: {e}"
        );
    }
}

#[tokio::test]
async fn emisor_de_principio_a_fin() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    let d = Datos::nuevos(&nit, "Empresa Uno");
    let crear = format!(
        "emisor crear --datos {} --ambiente pruebas --secretos-ref software-1",
        d.0.display()
    );
    admin(&b, &crear).await.unwrap();
    assert!(
        admin(&b, &crear)
            .await
            .unwrap_err()
            .contains("ya hay un emisor")
    );
    let e = b.api.emisor_por_nit(&nit).await.unwrap().unwrap();
    assert_eq!((e.ambiente, e.secretos_ref.as_str()), (2, "software-1"));

    let d2 = Datos::nuevos(&nit, "Empresa Dos");
    let act = format!("emisor actualizar {nit} --datos {}", d2.0.display());
    admin(&b, &act).await.unwrap();
    assert!(
        admin(&b, &act)
            .await
            .unwrap_err()
            .contains("nada que cambiar")
    );
    let ajeno = Datos::nuevos("900123456", "Otra");
    let e2 = admin(
        &b,
        &format!("emisor actualizar {nit} --datos {}", ajeno.0.display()),
    )
    .await;
    assert!(e2.unwrap_err().contains("900123456"));
    admin(
        &b,
        &format!("emisor actualizar {nit} --secretos-ref software-2"),
    )
    .await
    .unwrap();
    let l = admin(&b, "emisor listar").await.unwrap();
    assert!(
        l.contains(&format!("{nit}\tpruebas\tactivo\tsoftware-2\tEmpresa Dos")),
        "{l}"
    );

    admin(&b, &format!("emisor desactivar {nit}"))
        .await
        .unwrap();
    assert!(b.api.emisor_por_nit(&nit).await.unwrap().is_none());
    admin(&b, &format!("emisor activar {nit}")).await.unwrap();
    assert!(
        admin(&b, "emisor activar 1")
            .await
            .unwrap_err()
            .contains("no hay")
    );

    // Todo quedó en la auditoría, sin los datos del RUT.
    assert_eq!(
        verificar_cadena(b.api.pool(), e.id).await.unwrap().eventos,
        5
    );
    let evs: Vec<String> = fe_store::sqlx::query_scalar(
        "SELECT evento FROM auditoria WHERE emisor_id = $1 ORDER BY secuencia",
    )
    .bind(e.id)
    .fetch_all(b.api.pool())
    .await
    .unwrap();
    assert!(evs.iter().all(|x| x.contains("\"operador\":\"ana\"")));
    assert!(evs[1].contains("\"campos\":\"razon_social\""), "{}", evs[1]);
    assert!(!evs.concat().contains("Empresa"));

    // El rol de la API no puede administrar.
    let r = correr(
        &b.api,
        orden(&format!("emisor desactivar {nit}")).unwrap(),
        hoy(),
        "x",
    )
    .await;
    assert!(r.unwrap_err().contains("permission denied"));
}

#[tokio::test]
async fn rangos_cruces_y_eliminacion() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    let e = b.emisor(&nit, serde_json::json!({})).await;

    let r1 = id(admin(&b, &factura(&nit, "FE", 1, 1000)).await);
    let nc = format!("rango crear {nit} --clase nota-credito --prefijo");
    // Cruce entre clases y entre prefijos que dan el mismo número.
    let x = admin(&b, &format!("{nc} FE")).await.unwrap_err();
    assert!(x.contains("FE1 ") && x.contains(&r1.to_string()), "{x}");
    let x = admin(&b, &factura(&nit, "FE1", 1, 50)).await.unwrap_err();
    assert!(x.contains("FE11 "), "{x}");
    let rn = id(admin(&b, &format!("{nc} NC")).await);
    assert_eq!(
        numerar(&b, &nit, ClaseDocumento::NotaCredito).await,
        Ok("NC1".into())
    );
    // Otro emisor puede repetir la numeración.
    let otro = nit_aleatorio();
    b.emisor(&otro, serde_json::json!({})).await;
    id(admin(&b, &factura(&otro, "FE", 1, 1000)).await);

    // Dato errado: se elimina porque nunca se usó, y se registra bien.
    admin(&b, &format!("rango desactivar {r1}")).await.unwrap();
    let x = admin(&b, &factura(&nit, "FE", 1, 900)).await.unwrap_err();
    assert!(x.contains("elimínelo"), "{x}");
    admin(&b, &format!("rango eliminar {r1}")).await.unwrap();
    let r2 = id(admin(
        &b,
        &format!("{} --siguiente 501", factura(&nit, "FE", 1, 900)),
    )
    .await);
    assert_eq!(
        numerar(&b, &nit, ClaseDocumento::Factura).await,
        Ok("FE501".into())
    );

    // Se usa hasta el 502 y una resolución nueva sigue desde el 503.
    for _ in 0..2 {
        fe_store::sqlx::query(
            "UPDATE rangos_numeracion SET siguiente = siguiente + 1 WHERE id = $1",
        )
        .bind(r2)
        .execute(b.api.pool())
        .await
        .unwrap();
    }
    let x = admin(&b, &format!("rango eliminar {r2}"))
        .await
        .unwrap_err();
    assert!(x.contains("ya se usó"), "{x}");
    admin(&b, &format!("rango desactivar {r2}")).await.unwrap();
    let x = admin(&b, &factura(&nit, "FE", 502, 2000))
        .await
        .unwrap_err();
    assert!(x.contains("FE502 ") && x.contains("--siguiente"), "{x}");
    id(admin(&b, &factura(&nit, "FE", 503, 2000)).await);
    let x = admin(&b, &format!("rango activar {r2}")).await.unwrap_err();
    assert!(x.contains("FE503 "), "{x}");

    // Otra resolución sobre el rango completo, para los que sobraron.
    let otra = factura(&nit, "FE", 1, 900).replace("18760000001", "18760000002");
    let x = admin(&b, &otra).await.unwrap_err();
    assert!(x.contains("FE1 ") || x.contains("FE501 "), "{x}");

    let l = admin(&b, &format!("rango listar {nit}")).await.unwrap();
    assert_eq!(l.lines().count(), 4, "{l}");
    assert!(l.contains("\t503\t2000\t503\t1498\t"), "{l}");
    assert!(
        l.lines()
            .any(|f| f.starts_with(&r2.to_string()) && f.ends_with("\tinactivo"))
    );
    assert!(
        l.lines()
            .any(|f| f.starts_with(&rn.to_string()) && f.ends_with("\tvigente"))
    );
    // r1 (3), rn, r2 (2) y el último.
    assert_eq!(verificar_cadena(b.api.pool(), e).await.unwrap().eventos, 7);
}

#[tokio::test]
async fn rangos_incoherentes_y_contingencia() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    b.emisor(&nit, serde_json::json!({})).await;
    let buena = factura(&nit, "FE", 10, 20);
    for (mala, dice) in [
        (factura(&nit, "FE", 20, 10), "terminar después"),
        (factura(&nit, "FE", 0, 10), "empezar en 1"),
        (buena.replace("2090", "2021"), "ya terminó"),
        (
            buena.replace("2020-01-01", "2091-01-01"),
            "antes de empezar",
        ),
        (format!("{buena} --siguiente 21"), "dentro del rango"),
        (
            buena.replace("--clave-tecnica-ref rango-1", ""),
            "clave técnica es obligatoria",
        ),
        (format!("{buena} --contingencia"), "clave técnica"),
        (buena.replace(&nit, "12345"), "no hay un emisor"),
        (
            format!("rango crear {nit} --clase nota-debito --contingencia"),
            "solo hay contingencia",
        ),
        (
            format!("rango crear {nit} --clase nota-debito --resolucion 1"),
            "no va en notas",
        ),
    ] {
        let e = admin(&b, &mala).await.unwrap_err();
        assert!(e.contains(dice), "{dice}: {e}");
    }
    id(admin(&b, &buena).await);
    let c = factura(&nit, "CT", 1, 50).replace("--clave-tecnica-ref rango-1", "--contingencia");
    id(admin(&b, &c).await);
    let l = admin(&b, "rango listar").await.unwrap();
    assert!(l.contains("\tcontingencia\tCT\t"), "{l}");
}

#[tokio::test]
async fn otra_resolucion_con_el_mismo_inicio() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    b.emisor(&nit, serde_json::json!({})).await;
    let r = id(admin(&b, &factura(&nit, "FE", 1, 5000)).await);
    numerar(&b, &nit, ClaseDocumento::Factura).await.unwrap();
    fe_store::sqlx::query("UPDATE rangos_numeracion SET siguiente = siguiente + 1 WHERE id = $1")
        .bind(r)
        .execute(b.api.pool())
        .await
        .unwrap();
    admin(&b, &format!("rango desactivar {r}")).await.unwrap();
    let otra = factura(&nit, "FE", 1, 5000).replace("18760000001", "18760000002");
    let x = admin(&b, &otra).await.unwrap_err();
    assert!(x.contains("FE1 ") && x.contains("--siguiente"), "{x}");
    id(admin(&b, &format!("{otra} --siguiente 2")).await);
    assert_eq!(
        numerar(&b, &nit, ClaseDocumento::Factura).await,
        Ok("FE2".into())
    );
}

#[tokio::test]
async fn series_por_renovar() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    b.emisor(&nit, serde_json::json!({})).await;
    let ver = async || {
        let r = b.worker.rangos_por_renovar(hoy()).await.unwrap();
        (r.por_agotarse, r.por_vencer)
    };
    assert_eq!(ver().await, (0, 0));
    // Usado: 799 de 1000 y luego 800.
    let r = id(admin(
        &b,
        &format!("{} --siguiente 800", factura(&nit, "FE", 1, 1000)),
    )
    .await);
    assert_eq!(ver().await, (0, 0));
    fe_store::sqlx::query("UPDATE rangos_numeracion SET siguiente = siguiente + 1 WHERE id = $1")
        .bind(r)
        .execute(b.api.pool())
        .await
        .unwrap();
    assert_eq!(ver().await, (1, 0));
    // Con el rango siguiente registrado, el aviso termina.
    id(admin(&b, &factura(&nit, "FE", 1001, 2000)).await);
    assert_eq!(ver().await, (0, 0));
    // Vence en 29 días; con la renovación, no.
    let f = |d: i64| (hoy() + time::Duration::days(d)).to_string();
    let corta = factura(&nit, "AB", 1, 100).replace("2090-01-01", &f(29));
    let c = id(admin(&b, &corta).await);
    assert_eq!(ver().await, (0, 1));
    id(admin(
        &b,
        &factura(&nit, "AB", 101, 200).replace("2090-01-01", &f(30)),
    )
    .await);
    assert_eq!(ver().await, (0, 0));
    admin(&b, &format!("rango desactivar {c}")).await.unwrap();
    admin(&b, &format!("emisor desactivar {nit}"))
        .await
        .unwrap();
    assert_eq!(ver().await, (0, 0));
}

#[tokio::test]
async fn altas_simultaneas_no_se_cruzan() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    b.emisor(&nit, serde_json::json!({})).await;
    let ordenes: Vec<String> = (0..8)
        .map(|i| factura(&nit, "FE", 1 + i, 1000 + i))
        .collect();
    let mut t = tokio::task::JoinSet::new();
    for o in ordenes {
        let store = b.migrador.clone();
        t.spawn(async move { correr(&store, orden(&o).unwrap(), hoy(), "x").await.is_ok() });
    }
    let r = t.join_all().await;
    assert_eq!(r.iter().filter(|x| **x).count(), 1);
}

#[tokio::test]
async fn paso_a_produccion() {
    let Some(b) = bd().await else { return };
    let nit = nit_aleatorio();
    let e = b.emisor(&nit, serde_json::json!({})).await;
    let r = id(admin(&b, &factura(&nit, "SETP", 1, 100)).await);
    let pasar = format!("emisor pasar-a-produccion {nit}");
    let x = admin(&b, &pasar).await.unwrap_err();
    assert!(x.contains("rango(s) activo(s)"), "{x}");
    admin(&b, &format!("rango desactivar {r}")).await.unwrap();

    fe_store::sqlx::query(
        "INSERT INTO periodos_contingencia (id, emisor_id, origen, motivo, iniciado_por)
         VALUES (gen_random_uuid(), $1, 'manual', 'prueba', 'x')",
    )
    .bind(e)
    .execute(b.migrador.pool())
    .await
    .unwrap();
    for o in [pasar.clone(), format!("emisor desactivar {nit}")] {
        let x = admin(&b, &o).await.unwrap_err();
        assert!(x.contains("contingencia abierta"), "{x}");
    }
    fe_store::sqlx::query(
        "UPDATE periodos_contingencia SET restablecido_en = now(), restablecido_por = 'x'
          WHERE emisor_id = $1",
    )
    .bind(e)
    .execute(b.migrador.pool())
    .await
    .unwrap();

    let nc = id(admin(
        &b,
        &format!("rango crear {nit} --clase nota-credito --prefijo NC"),
    )
    .await);
    admin(&b, &format!("rango desactivar {nc}")).await.unwrap();
    admin(&b, &pasar).await.unwrap();
    // La numeración de facturas de pruebas no vuelve; la de notas sigue.
    let x = admin(&b, &format!("rango activar {r}")).await.unwrap_err();
    assert!(x.contains("rango de pruebas"), "{x}");
    admin(&b, &format!("rango activar {nc}")).await.unwrap();
    id(admin(&b, &factura(&nit, "FE", 1, 100)).await);
    assert_eq!(
        b.api.emisor_por_nit(&nit).await.unwrap().unwrap().ambiente,
        1
    );
    assert!(admin(&b, &pasar).await.unwrap_err().contains("ya está"));
}
