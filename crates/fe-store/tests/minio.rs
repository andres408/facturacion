//! `AlmacenS3` contra un MinIO real (el del compose, con Object Lock).
//!
//! Se omite sin `FE_S3_PRUEBAS_ENDPOINT`. Credenciales por archivo:
//! `FE_S3_PRUEBAS_ACCESS_KEY_ARCHIVO`, `FE_S3_PRUEBAS_SECRET_KEY_ARCHIVO`;
//! bucket en `FE_S3_PRUEBAS_BUCKET` (por defecto `fe-documentos`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use fe_store::almacen::{AlmacenObjetos, AlmacenS3, ConfigS3, ErrorAlmacen};
use secrecy::SecretString;

fn leer(var: &str) -> SecretString {
    let ruta = std::env::var(var).expect(var);
    SecretString::from(std::fs::read_to_string(ruta).unwrap().trim())
}

fn almacen(secret_key: SecretString) -> Option<AlmacenS3> {
    let endpoint = std::env::var("FE_S3_PRUEBAS_ENDPOINT").ok()?;
    let c = ConfigS3 {
        permitir_http: endpoint.starts_with("http://"),
        endpoint,
        bucket: std::env::var("FE_S3_PRUEBAS_BUCKET").unwrap_or_else(|_| "fe-documentos".into()),
        region: "us-east-1".into(),
        access_key: leer("FE_S3_PRUEBAS_ACCESS_KEY_ARCHIVO"),
        secret_key,
        timeout: Duration::from_secs(5),
        ca_pem: None,
    };
    Some(AlmacenS3::nuevo(&c).unwrap())
}

#[tokio::test]
async fn put_condicional_get_e_idempotencia() {
    if std::env::var("FE_S3_PRUEBAS_ENDPOINT").is_err() {
        eprintln!("omitida: sin FE_S3_PRUEBAS_ENDPOINT");
        return;
    }
    let s = almacen(leer("FE_S3_PRUEBAS_SECRET_KEY_ARCHIVO")).unwrap();
    let llave = format!("pruebas/{}/xml-firmado.xml", uuid::Uuid::new_v4());
    let xml = b"<?xml version=\"1.0\"?><Invoice/>".to_vec();
    s.guardar(&llave, xml.clone(), "application/xml")
        .await
        .unwrap();
    assert_eq!(s.leer(&llave).await.unwrap(), xml);
    // Mismo contenido: idempotente (412 + comparación).
    s.guardar(&llave, xml.clone(), "application/xml")
        .await
        .unwrap();
    // Otro contenido: nunca sobrescribe.
    assert_eq!(
        s.guardar(&llave, b"<otro/>".to_vec(), "application/xml")
            .await,
        Err(ErrorAlmacen::YaExiste)
    );
    assert_eq!(s.leer(&llave).await.unwrap(), xml);
    assert_eq!(
        s.leer("pruebas/no-existe.xml").await,
        Err(ErrorAlmacen::NoEncontrado)
    );
    // Credencial incorrecta: firma rechazada.
    let malo = almacen(SecretString::from("clave-incorrecta-de-prueba")).unwrap();
    assert!(matches!(
        malo.leer(&llave).await,
        Err(ErrorAlmacen::NoDisponible(_))
    ));
}
