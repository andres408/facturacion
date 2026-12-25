//! Integración con Vault Transit (`--features firma-vault,pruebas`).
//!
//! Ignorada por defecto: necesita un Vault (el de desarrollo del stack,
//! `docker-compose.yml`) y dos variables:
//! - `FE_VAULT_URL`, p. ej. `http://vault:8200` (red `facturacion_backend`);
//! - `FE_VAULT_TOKEN_ARCHIVO`: archivo con el token (el secreto de compose
//!   montado de solo lectura). El token se lee aquí, en tiempo de ejecución,
//!   a un `SecretString`, y nunca se imprime.
//!
//! Flujo (el recomendado en `firmador/vault.rs`): montar Transit, crear una
//! llave RSA-2048 no exportable, pedir a Vault el CSR, certificarlo con la
//! subordinada de prueba, cargar la cadena con `set-certificate`, firmar un
//! documento XAdES con [`FirmadorVaultTransit`] (`prehashed=true`,
//! `pkcs1v15`) y verificarlo con el certificado. Al final borra la llave.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use fe_crypto::firmador::{ConfigVault, FirmadorVaultTransit};
use fe_crypto::pruebas::PkiPruebas;
use fe_crypto::{
    CadenaCertificados, ErrorFirmador, OpcionesFirma, OpcionesVerificacion, Signer,
    firmar_enveloped, verificar_firma_con,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use time::OffsetDateTime;

const MONTAJE: &str = "fe-transit-pruebas";

const DOC: &str = r#"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2" xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"><ext:UBLExtensions><ext:UBLExtension><ext:ExtensionContent></ext:ExtensionContent></ext:UBLExtension></ext:UBLExtensions><cbc:ID>SETP990000001</cbc:ID></Invoice>"#;

struct Admin {
    url: String,
    token: SecretString,
    http: reqwest::blocking::Client,
}

impl Admin {
    fn llamar(&self, metodo: reqwest::Method, ruta: &str, cuerpo: Option<Value>) -> (u16, Value) {
        let mut t = reqwest::header::HeaderValue::from_str(self.token.expose_secret()).unwrap();
        t.set_sensitive(true);
        let mut r = self
            .http
            .request(metodo, format!("{}/v1/{ruta}", self.url))
            .header("X-Vault-Token", t);
        if let Some(c) = cuerpo {
            r = r
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(c.to_string());
        }
        let resp = r.send().expect("Vault no responde");
        let estado = resp.status().as_u16();
        let texto = resp.text().unwrap_or_default();
        (estado, serde_json::from_str(&texto).unwrap_or(Value::Null))
    }

    fn ok(&self, metodo: reqwest::Method, ruta: &str, cuerpo: Option<Value>) -> Value {
        let (estado, v) = self.llamar(metodo, ruta, cuerpo);
        // Solo el estado y los mensajes de error de Vault (no llevan el token).
        assert!(
            (200..300).contains(&estado),
            "{ruta}: {estado} {}",
            v["errors"]
        );
        v
    }
}

fn entorno() -> (String, SecretString) {
    let url = std::env::var("FE_VAULT_URL").expect("FE_VAULT_URL");
    let archivo = std::env::var_os("FE_VAULT_TOKEN_ARCHIVO").expect("FE_VAULT_TOKEN_ARCHIVO");
    let token = std::fs::read_to_string(archivo).expect("no se pudo leer el token");
    (url, SecretString::from(token.trim().to_owned()))
}

fn config(url: &str, llave: &str, version: u32, token: SecretString) -> ConfigVault {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let token_archivo =
        std::env::temp_dir().join(format!("fe-prueba-vault-{}-{n}", std::process::id()));
    std::fs::write(&token_archivo, token.expose_secret()).unwrap();
    ConfigVault {
        url: url.to_owned(),
        montaje: MONTAJE.into(),
        llave: llave.to_owned(),
        version_llave: version,
        token_archivo,
        anclas_tls: Vec::new(),
        timeout: Duration::from_secs(5),
        // Vault de desarrollo, red interna del stack. En producción: https.
        permitir_http: true,
    }
}

#[test]
#[ignore = "requiere Vault: FE_VAULT_URL y FE_VAULT_TOKEN_ARCHIVO"]
fn firma_xades_con_vault_transit() {
    let (url, token) = entorno();
    let admin = Admin {
        url: url.clone(),
        token: token.clone(),
        http: reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    };
    use reqwest::Method;

    // 1. Motor Transit (idempotente) y llave RSA-2048 no exportable.
    let (estado, v) = admin.llamar(
        Method::POST,
        &format!("sys/mounts/{MONTAJE}"),
        Some(json!({"type": "transit"})),
    );
    assert!(
        (200..300).contains(&estado) || v["errors"].to_string().contains("already in use"),
        "montaje: {estado} {}",
        v["errors"]
    );
    let llave = format!(
        "fe-prueba-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp()
    );
    admin.ok(
        Method::POST,
        &format!("{MONTAJE}/keys/{llave}"),
        Some(json!({"type": "rsa-2048", "exportable": false})),
    );

    // 2. CSR generado por Vault (la llave privada no sale), certificado por
    //    la subordinada de prueba y cargado en Vault.
    let csr = admin.ok(
        Method::POST,
        &format!("{MONTAJE}/keys/{llave}/csr"),
        Some(json!({})),
    );
    let csr = csr["data"]["csr"].as_str().expect("csr");
    let pki = PkiPruebas::global();
    let (cert, cert_pem) = pki
        .certificar_csr(csr, "EMPRESA DE PRUEBAS S.A.S. (VAULT)")
        .unwrap();
    admin.ok(
        Method::POST,
        &format!("{MONTAJE}/keys/{llave}/set-certificate"),
        Some(json!({"certificate_chain": format!("{cert_pem}{}{}", pki.subordinada_pem, pki.raiz_pem)})),
    );
    let cadena =
        CadenaCertificados::nueva(vec![cert, pki.subordinada.clone(), pki.raiz.clone()]).unwrap();

    // 3. Firmador: la llave corresponde al certificado.
    let firmador =
        FirmadorVaultTransit::nuevo(config(&url, &llave, 1, token.clone()), cadena.clone())
            .unwrap();
    firmador.verificar_llave().unwrap();

    // 4. XAdES-EPES firmado en Vault y verificado localmente.
    let pos = DOC.find("<ext:ExtensionContent>").unwrap() + "<ext:ExtensionContent>".len();
    let instante = OffsetDateTime::now_utc().to_offset(time::macros::offset!(-5));
    let xml = firmar_enveloped(
        DOC.as_bytes(),
        pos,
        None,
        &firmador,
        &OpcionesFirma::en(instante),
    )
    .unwrap();
    let v = verificar_firma_con(
        &xml,
        &pki.ancla(),
        &OpcionesVerificacion {
            // El documento de prueba no tiene cbc:IssueDate.
            fecha_emision: false,
            ..OpcionesVerificacion::en(OffsetDateTime::now_utc())
        },
    )
    .unwrap();
    assert_eq!(v.firmante, *cadena.firmante());

    // 5. Desde tokio: el cliente bloqueante corre en spawn_blocking.
    let f: Arc<dyn Signer> = Arc::new(firmador);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let firma = rt
        .block_on(fe_crypto::firmador::firmar_en_pool(
            Arc::clone(&f),
            b"mensaje".to_vec(),
        ))
        .unwrap();
    assert!(
        cadena
            .firmante()
            .verificar_rsa(f.algoritmo(), b"mensaje", &firma)
            .unwrap()
    );

    // 6. Token inválido: error tipado con el estado, sin el token.
    let malo = FirmadorVaultTransit::nuevo(
        config(
            &url,
            &llave,
            1,
            SecretString::from("token-invalido".to_owned()),
        ),
        cadena.clone(),
    )
    .unwrap();
    let e = malo.firmar(b"x").unwrap_err();
    assert!(matches!(e, ErrorFirmador::Remoto { estado: 403 }), "{e}");
    assert!(!format!("{e:?}").contains("token-invalido"));
    // Llave inexistente.
    let otra =
        FirmadorVaultTransit::nuevo(config(&url, "no-existe", 1, token.clone()), cadena.clone())
            .unwrap();
    assert!(matches!(
        otra.firmar(b"x"),
        Err(ErrorFirmador::Remoto { .. })
    ));

    // 7. Rotación de la llave en Transit: con key_version fijado en 1 se
    //    sigue firmando con la llave del certificado; con la versión 2 (otra
    //    llave) firmar_enveloped lo detecta y no entrega el documento.
    admin.ok(
        Method::POST,
        &format!("{MONTAJE}/keys/{llave}/rotate"),
        Some(json!({})),
    );
    let v1 = FirmadorVaultTransit::nuevo(config(&url, &llave, 1, token.clone()), cadena.clone())
        .unwrap();
    let xml =
        firmar_enveloped(DOC.as_bytes(), pos, None, &v1, &OpcionesFirma::en(instante)).unwrap();
    verificar_firma_con(
        &xml,
        &pki.ancla(),
        &OpcionesVerificacion {
            fecha_emision: false,
            ..OpcionesVerificacion::en(OffsetDateTime::now_utc())
        },
    )
    .unwrap();
    let v2 = FirmadorVaultTransit::nuevo(config(&url, &llave, 2, token.clone()), cadena.clone())
        .unwrap();
    assert_eq!(
        firmar_enveloped(DOC.as_bytes(), pos, None, &v2, &OpcionesFirma::en(instante)),
        Err(fe_crypto::ErrorFirma::ValorFirma)
    );
    assert_eq!(v2.verificar_llave(), Err(ErrorFirmador::Llave));

    // 8. Limpieza: la llave de prueba se borra.
    admin.ok(
        Method::POST,
        &format!("{MONTAJE}/keys/{llave}/config"),
        Some(json!({"deletion_allowed": true})),
    );
    admin.ok(Method::DELETE, &format!("{MONTAJE}/keys/{llave}"), None);
}
