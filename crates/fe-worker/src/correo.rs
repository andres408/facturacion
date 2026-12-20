//! Correo al adquirente (anexo §9.1, pág. 635-636).
//!
//! - **Asunto**: `NIT del facturador; Nombre del facturador; Número del
//!   documento (cbc:ID); Código del tipo de documento; Nombre comercial`
//!   y, opcional, `; Línea de negocio`, separados por `;` (ejemplo de la
//!   pág. 636: `99998888; Facturador Ejemplo; FEV500;01; Facturador
//!   Ejemplo;ContabilidadBog`). Se toma del XML firmado (XPath de la tabla
//!   de la pág. 636). Para las notas el código es el de la tabla de tipos
//!   de documento: 91 nota crédito, 92 nota débito.
//! - **Adjunto**: un único `.zip` con el `AttachedDocument` (que lleva la
//!   factura y el `ApplicationResponse`) y, opcional, el PDF (pág. 635). Los
//!   nombres de archivo no los reglamenta la DIAN (pág. 635): se usa el del
//!   `AttachedDocument` (`ad…`) para el XML, el PDF y el ZIP.
//! - **Peso máximo por envío**: 2 MB (pág. 635), [`MAX_MENSAJE`], medido
//!   sobre el **mensaje completo** tal como sale al SMTP (cabeceras, cuerpo
//!   y el ZIP en base64), no sobre el ZIP.
//! - **Cuerpo**: no reglamentado.
//!
//! El transporte real es `lettre` con TLS (rustls + aws-lc-rs, solo las
//! anclas configuradas) y credenciales leídas de archivos de secretos. La
//! dirección del adquirente es PII: viaja en [`SecretString`] y nunca se
//! registra en logs ni en errores.
//!
//! Credenciales SMTP: llegan como [`SecretString`] (se borran de memoria al
//! soltar la configuración). `lettre` 0.11 solo acepta `String` en
//! `Credentials::new` y guarda su propia copia sin `zeroize` mientras vive
//! el transporte: es el límite de la librería (no hay API con secretos).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use lettre::message::header::ContentType;
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport as _, Message, Tokio1Executor};
use secrecy::{ExposeSecret as _, SecretString};

/// Peso máximo del mensaje completo (pág. 635: 2 MB por envío). Se toma el
/// valor decimal (2 000 000 bytes), el más estricto de las dos lecturas.
pub const MAX_MENSAJE: usize = 2_000_000;

/// Futuro en caja (el trait se usa como `dyn`).
pub type Futuro<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error de envío. Sin direcciones ni contenido.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ErrorCorreo {
    /// El servidor rechazó el mensaje de forma permanente (5xx).
    #[error("SMTP: rechazo permanente ({0})")]
    Permanente(String),
    /// Falla transitoria (conexión, TLS, timeout, 4xx): se reintenta.
    #[error("SMTP: falla transitoria ({0})")]
    Transitorio(String),
    /// El mensaje no se pudo armar (dirección inválida, mayor que 2 MB):
    /// **no** se reintenta.
    #[error("correo inválido: {0}")]
    Mensaje(&'static str),
}

impl ErrorCorreo {
    /// Código corto para logs, métricas y el outbox.
    #[must_use]
    pub fn codigo(&self) -> String {
        match self {
            Self::Permanente(c) => format!("smtp-permanente-{c}"),
            Self::Transitorio(c) => format!("smtp-transitorio-{c}"),
            Self::Mensaje(m) => format!("correo-invalido-{}", m.replace(' ', "-")),
        }
    }
}

/// Correo a enviar. `Debug` no muestra el destinatario.
pub struct Correo {
    /// Destinatario (PII).
    pub destino: SecretString,
    /// Asunto (anexo §9.1).
    pub asunto: String,
    /// Cuerpo de texto.
    pub cuerpo: String,
    /// `Message-ID` fijo del documento (`<id@dominio>`).
    pub message_id: String,
    /// Nombre del ZIP adjunto.
    pub nombre_adjunto: String,
    /// ZIP adjunto.
    pub adjunto: Vec<u8>,
}

impl std::fmt::Debug for Correo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Correo")
            .field("message_id", &self.message_id)
            .field("adjunto", &self.adjunto.len())
            .finish_non_exhaustive()
    }
}

/// Envía correos.
pub trait Mensajero: Send + Sync {
    /// Envía `correo`; `Ok` cuando el servidor lo aceptó.
    fn enviar<'a>(&'a self, correo: &'a Correo) -> Futuro<'a, Result<(), ErrorCorreo>>;

    /// Tamaño en bytes del mensaje tal como saldría al SMTP (para el tope
    /// de 2 MB). Síncrono y con CPU: llamarlo en `spawn_blocking`.
    ///
    /// # Errors
    /// [`ErrorCorreo::Mensaje`].
    fn medir(&self, correo: &Correo) -> Result<usize, ErrorCorreo>;
}

/// Seguridad de la conexión SMTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModoTls {
    /// TLS implícito (puerto 465).
    Implicito,
    /// `STARTTLS` obligatorio (puerto 587).
    Starttls,
    /// Sin TLS: **solo desarrollo** (SMTP de prueba en la red interna).
    SinTlsSoloDesarrollo,
}

/// Configuración del SMTP. `Debug` sin credenciales.
pub struct ConfigSmtp {
    /// Servidor.
    pub host: String,
    /// Puerto.
    pub puerto: u16,
    /// TLS.
    pub tls: ModoTls,
    /// Anclas TLS (PEM): las **únicas** CA aceptadas para el servidor.
    pub ca_pem: Option<Vec<u8>>,
    /// Usuario y contraseña (archivos de secretos).
    pub credenciales: Option<(SecretString, SecretString)>,
    /// Remitente (`facturacion@empresa.com`).
    pub remitente: String,
    /// Nombre para `EHLO`.
    pub hello: String,
    /// Timeout de cada operación.
    pub timeout: Duration,
}

impl std::fmt::Debug for ConfigSmtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigSmtp")
            .field("host", &self.host)
            .field("puerto", &self.puerto)
            .field("tls", &self.tls)
            .field("credenciales", &self.credenciales.is_some())
            .finish_non_exhaustive()
    }
}

/// Mensajero SMTP con `lettre`.
pub struct MensajeroSmtp {
    transporte: AsyncSmtpTransport<Tokio1Executor>,
    remitente: Mailbox,
}

impl std::fmt::Debug for MensajeroSmtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MensajeroSmtp").finish_non_exhaustive()
    }
}

impl MensajeroSmtp {
    /// Construye el transporte (no se conecta todavía).
    ///
    /// # Errors
    /// Mensaje sin secretos.
    pub fn nuevo(c: &ConfigSmtp) -> Result<Self, String> {
        let remitente: Mailbox = c
            .remitente
            .parse()
            .map_err(|_| "remitente SMTP inválido".to_owned())?;
        let tls = match c.tls {
            ModoTls::SinTlsSoloDesarrollo => Tls::None,
            modo => {
                let mut b = TlsParameters::builder(c.host.clone())
                    .certificate_store(CertificateStore::None);
                let pem = c
                    .ca_pem
                    .as_deref()
                    .ok_or("falta la CA del servidor SMTP (FE_SMTP_CA_ARCHIVO)")?;
                for bloque in pem_certificados(pem) {
                    let cert = Certificate::from_pem(&bloque)
                        .map_err(|_| "CA del SMTP inválida".to_owned())?;
                    b = b.add_root_certificate(cert);
                }
                let p = b
                    .build_rustls()
                    .map_err(|_| "parámetros TLS del SMTP inválidos".to_owned())?;
                if modo == ModoTls::Implicito {
                    Tls::Wrapper(p)
                } else {
                    Tls::Required(p)
                }
            }
        };
        let mut t = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(c.host.clone())
            .port(c.puerto)
            .tls(tls)
            .hello_name(ClientId::Domain(c.hello.clone()))
            .timeout(Some(c.timeout));
        if let Some((u, p)) = &c.credenciales {
            t = t.credentials(Credentials::new(
                u.expose_secret().to_owned(),
                p.expose_secret().to_owned(),
            ));
        }
        Ok(Self {
            transporte: t.build(),
            remitente,
        })
    }
}

/// Separa los bloques PEM de un archivo con varios certificados.
fn pem_certificados(pem: &[u8]) -> Vec<Vec<u8>> {
    let texto = String::from_utf8_lossy(pem);
    let mut v = Vec::new();
    let mut actual = String::new();
    for l in texto.lines() {
        if l.starts_with("-----BEGIN CERTIFICATE-----") {
            actual.clear();
        }
        actual.push_str(l);
        actual.push('\n');
        if l.starts_with("-----END CERTIFICATE-----") {
            v.push(std::mem::take(&mut actual).into_bytes());
        }
    }
    v
}

/// Arma el mensaje MIME.
///
/// # Errors
/// [`ErrorCorreo::Mensaje`].
pub fn mensaje(remitente: &Mailbox, c: &Correo) -> Result<Message, ErrorCorreo> {
    let destino: Mailbox = c
        .destino
        .expose_secret()
        .parse()
        .map_err(|_| ErrorCorreo::Mensaje("destinatario inválido"))?;
    let zip = ContentType::parse("application/zip")
        .map_err(|_| ErrorCorreo::Mensaje("tipo de contenido"))?;
    Message::builder()
        .from(remitente.clone())
        .to(destino)
        .subject(c.asunto.clone())
        .message_id(Some(c.message_id.clone()))
        .multipart(
            MultiPart::mixed()
                .singlepart(SinglePart::plain(c.cuerpo.clone()))
                .singlepart(Attachment::new(c.nombre_adjunto.clone()).body(c.adjunto.clone(), zip)),
        )
        .map_err(|_| ErrorCorreo::Mensaje("mensaje"))
}

impl Mensajero for MensajeroSmtp {
    fn enviar<'a>(&'a self, c: &'a Correo) -> Futuro<'a, Result<(), ErrorCorreo>> {
        Box::pin(async move {
            let m = mensaje(&self.remitente, c)?;
            // El tope se verifica sobre los bytes que salen (una sola vez).
            let datos = m.formatted();
            if datos.len() > MAX_MENSAJE {
                return Err(ErrorCorreo::Mensaje("correo mayor que 2 MB"));
            }
            match self.transporte.send_raw(m.envelope(), &datos).await {
                Ok(_) => Ok(()),
                Err(e) => {
                    let codigo = e
                        .status()
                        .map_or_else(|| "conexion".to_owned(), |s| s.to_string());
                    if e.is_permanent() {
                        Err(ErrorCorreo::Permanente(codigo))
                    } else {
                        Err(ErrorCorreo::Transitorio(codigo))
                    }
                }
            }
        })
    }

    fn medir(&self, c: &Correo) -> Result<usize, ErrorCorreo> {
        Ok(mensaje(&self.remitente, c)?.formatted().len())
    }
}

/// Campo del asunto: sin `;` (separador) ni saltos de línea.
fn campo(t: &str) -> String {
    t.chars()
        .map(|c| if c == ';' || c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Asunto del correo (§9.1, pág. 635-636) a partir del XML firmado.
///
/// # Errors
/// [`ErrorCorreo::Mensaje`] si el XML no trae los campos.
pub fn asunto(xml: &[u8], linea_negocio: Option<&str>) -> Result<String, ErrorCorreo> {
    let s = std::str::from_utf8(xml).map_err(|_| ErrorCorreo::Mensaje("XML"))?;
    let raiz = fe_ubl::leer::leer(s).map_err(|_| ErrorCorreo::Mensaje("XML"))?;
    let pts = raiz
        .ruta(&["AccountingSupplierParty", "Party", "PartyTaxScheme"])
        .ok_or(ErrorCorreo::Mensaje("emisor"))?;
    let nit = pts
        .texto_en(&["CompanyID"])
        .ok_or(ErrorCorreo::Mensaje("NIT"))?;
    let nombre = pts
        .texto_en(&["RegistrationName"])
        .ok_or(ErrorCorreo::Mensaje("razón social"))?;
    let numero = raiz
        .texto_en(&["ID"])
        .ok_or(ErrorCorreo::Mensaje("número"))?;
    let codigo = match raiz.nombre.as_str() {
        "Invoice" => raiz.texto_en(&["InvoiceTypeCode"]).unwrap_or("01"),
        "CreditNote" => raiz.texto_en(&["CreditNoteTypeCode"]).unwrap_or("91"),
        _ => "92",
    };
    let comercial = raiz
        .texto_en(&["AccountingSupplierParty", "Party", "PartyName", "Name"])
        .filter(|n| !n.is_empty())
        .unwrap_or(nombre);
    let mut partes = vec![
        campo(nit),
        campo(nombre),
        campo(numero),
        campo(codigo),
        campo(comercial),
    ];
    if let Some(l) = linea_negocio.filter(|l| !l.trim().is_empty()) {
        partes.push(campo(l));
    }
    Ok(partes.join(";"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn campos_del_asunto() {
        assert_eq!(campo(" A;B\r\nC "), "A B  C");
    }

    #[test]
    fn asunto_de_una_factura() {
        let xml = r#"<Invoice xmlns:cbc="c" xmlns:cac="a"><cbc:ID>FEV500</cbc:ID><cbc:InvoiceTypeCode>01</cbc:InvoiceTypeCode>
            <cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Facturador Ejemplo</cbc:Name></cac:PartyName>
            <cac:PartyTaxScheme><cbc:RegistrationName>Facturador Ejemplo</cbc:RegistrationName><cbc:CompanyID>99998888</cbc:CompanyID></cac:PartyTaxScheme>
            </cac:Party></cac:AccountingSupplierParty></Invoice>"#;
        assert_eq!(
            asunto(xml.as_bytes(), Some("ContabilidadBog")).unwrap(),
            "99998888;Facturador Ejemplo;FEV500;01;Facturador Ejemplo;ContabilidadBog"
        );
        let nd = xml
            .replace("Invoice", "DebitNote")
            .replace("<cbc:InvoiceTypeCode>01</cbc:InvoiceTypeCode>", "");
        assert!(asunto(nd.as_bytes(), None).unwrap().contains(";92;"));
    }

    #[test]
    fn debug_sin_destinatario() {
        let c = Correo {
            destino: SecretString::from("persona@example.com"),
            asunto: "x".into(),
            cuerpo: "y".into(),
            message_id: "<a@b>".into(),
            nombre_adjunto: "a.zip".into(),
            adjunto: vec![1, 2, 3],
        };
        assert!(!format!("{c:?}").contains("persona"));
    }

    #[test]
    fn mensaje_mime_con_zip_y_message_id() {
        let c = Correo {
            destino: SecretString::from("persona@example.com"),
            asunto: "900;Emisor;SETP1;01;Emisor".into(),
            cuerpo: "Adjuntamos".into(),
            message_id: "<abc@fe.example.com>".into(),
            nombre_adjunto: "ad0900000000000260000000A.zip".into(),
            adjunto: vec![0x50, 0x4b, 3, 4, 0, 1, 2, 3],
        };
        let r: Mailbox = "fe@example.com".parse().unwrap();
        let m = String::from_utf8(mensaje(&r, &c).unwrap().formatted()).unwrap();
        println!("{m}");
        assert!(m.contains("Message-ID: <abc@fe.example.com>"), "{m}");
        assert!(m.contains("Subject: 900;Emisor;SETP1;01;Emisor"), "{m}");
        assert!(m.contains("application/zip"), "{m}");
        assert!(m.contains("ad0900000000000260000000A.zip"), "{m}");
    }

    fn mensajero_dev() -> MensajeroSmtp {
        MensajeroSmtp::nuevo(&ConfigSmtp {
            host: "localhost".into(),
            puerto: 1,
            tls: ModoTls::SinTlsSoloDesarrollo,
            ca_pem: None,
            credenciales: None,
            remitente: "fe@example.com".into(),
            hello: "fe.example.com".into(),
            timeout: Duration::from_millis(100),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn el_tope_se_mide_sobre_el_mensaje_completo() {
        let m = mensajero_dev();
        let mut c = Correo {
            destino: SecretString::from("persona@example.com"),
            asunto: "x".into(),
            cuerpo: "y".into(),
            message_id: "<a@b.example.com>".into(),
            nombre_adjunto: "a.zip".into(),
            // 1,6 MB de adjunto: menos que el tope, pero en base64 (+33 %)
            // el mensaje lo pasa.
            adjunto: vec![0xff; 1_600_000],
        };
        let n = m.medir(&c).unwrap();
        assert!(n > MAX_MENSAJE, "{n}");
        // `enviar` lo rechaza sin conectarse (no reintentable).
        let r = m.enviar(&c).await;
        assert!(matches!(r, Err(ErrorCorreo::Mensaje(_))), "{r:?}");
        c.adjunto.truncate(1000);
        assert!(m.medir(&c).unwrap() < MAX_MENSAJE);
        // Destinatario inválido: error de mensaje (no reintentable).
        c.destino = SecretString::from("no es correo");
        assert!(matches!(m.medir(&c), Err(ErrorCorreo::Mensaje(_))));
    }
}
