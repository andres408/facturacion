//! `fe-cli test-set --simulado` de punta a punta contra el simulador.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use clap::Parser as _;

fn temporal(nombre: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fe-cli-it-{nombre}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

async fn correr(args: &[&str]) -> u8 {
    let cli = fe_cli::Cli::try_parse_from(args).unwrap();
    fe_cli::ejecutar(cli).await.unwrap().codigo
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_completo_aceptado() {
    let d = temporal("set");
    let s = d.to_str().unwrap();
    let codigo = correr(&["fe-cli", "--simulado", "test-set", "--salida", s]).await;
    assert_eq!(codigo, 0);
    let resumen: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("resumen.json")).unwrap()).unwrap();
    assert_eq!(resumen["aceptados"], 10);
    assert_eq!(resumen["rechazados"], 0);
    let docs = resumen["documentos"].as_array().unwrap();
    let facturas: Vec<_> = docs.iter().filter(|x| x["clase"] == "factura").collect();
    assert_eq!(facturas.len(), 6);
    assert_eq!(
        docs.iter().filter(|x| x["clase"] == "nota_credito").count(),
        2
    );
    assert_eq!(
        docs.iter().filter(|x| x["clase"] == "nota_debito").count(),
        2
    );
    // Las notas referencian facturas del set con su CUFE real.
    for n in docs.iter().filter(|x| x["clase"] != "factura") {
        assert!(facturas.iter().any(|f| f["cufe"] == n["referencia"]), "{n}");
    }
    // Variantes distintas.
    let variantes: std::collections::HashSet<_> = facturas
        .iter()
        .map(|f| f["variante"].as_str().unwrap())
        .collect();
    assert_eq!(variantes.len(), 6);
    // Nombres de archivo del anexo.
    assert!(
        facturas[0]["archivo"]
            .as_str()
            .unwrap()
            .starts_with("fv0900373076000")
    );
    // Respuestas guardadas.
    let ars = std::fs::read_dir(d.join("respuestas"))
        .unwrap()
        .filter(|x| {
            x.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with("-application-response.xml")
        })
        .count();
    assert_eq!(ars, 10);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let modo = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(modo(d.clone()), 0o700);
        assert_eq!(modo(d.join("resumen.json")), 0o600);
    }

    // Segunda corrida en el mismo directorio: números y nombres nuevos.
    let codigo = correr(&[
        "fe-cli",
        "--simulado",
        "test-set",
        "--salida",
        s,
        "--facturas",
        "1",
        "--notas-credito",
        "0",
        "--notas-debito",
        "0",
    ])
    .await;
    assert_eq!(codigo, 0);
    let r2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("resumen.json")).unwrap()).unwrap();
    let n2 = r2["documentos"][0]["numero"].as_str().unwrap().to_owned();
    assert!(facturas.iter().all(|f| f["numero"] != n2.as_str()), "{n2}");
    let estado: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.join("estado.json")).unwrap()).unwrap();
    assert_eq!(estado["siguiente_factura"], 990_000_007);
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn numeracion_y_estado_simulados() {
    assert_eq!(correr(&["fe-cli", "--simulado", "numeracion"]).await, 0);
    // TrackId desconocido: error NoEncontrado.
    let cli = fe_cli::Cli::try_parse_from(["fe-cli", "--simulado", "estado", "abc"]).unwrap();
    assert!(fe_cli::ejecutar(cli).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sin_config_no_hay_envio_real() {
    let cli = fe_cli::Cli::try_parse_from(["fe-cli", "test-set"]).unwrap();
    assert!(matches!(
        fe_cli::ejecutar(cli).await,
        Err(fe_cli::ErrorCli::Config(_))
    ));
}
