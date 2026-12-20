//! Servidor SMTP mínimo en proceso para las pruebas: TLS implícito (CA
//! efímera ECDSA P-256), `AUTH PLAIN` con credenciales ficticias y
//! almacenamiento de los mensajes en memoria. Con [`ServidorSmtp::caer`]
//! responde `421` al conectar y `451` a `MAIL FROM` (falla transitoria).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsAcceptor;

/// Mensaje recibido.
#[derive(Debug, Clone)]
pub struct Mensaje {
    pub de: String,
    pub para: Vec<String>,
    pub datos: Vec<u8>,
    pub autenticado: bool,
}

impl Mensaje {
    pub fn texto(&self) -> String {
        String::from_utf8_lossy(&self.datos).into_owned()
    }

    /// Valor de una cabecera (desplegada).
    pub fn cabecera(&self, nombre: &str) -> Option<String> {
        let t = self.texto();
        let cab = t
            .split("\r\n\r\n")
            .next()?
            .replace("\r\n ", " ")
            .replace("\r\n\t", " ");
        cab.lines().find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(nombre).then(|| v.trim().to_owned())
        })
    }

    /// Adjunto `application/zip` decodificado (único adjunto del correo).
    pub fn adjunto_zip(&self) -> Option<(String, Vec<u8>)> {
        let t = self.texto();
        let i = t.find("Content-Disposition: attachment")?;
        let parte = &t[i..];
        if !parte.contains("Content-Type: application/zip") {
            return None;
        }
        let nombre = parte
            .split("filename=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())?
            .to_owned();
        let cuerpo = parte.split("\r\n\r\n").nth(1)?;
        let fin = cuerpo.find("\r\n--").unwrap_or(cuerpo.len());
        let b64: String = cuerpo[..fin].split_whitespace().collect();
        let datos = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        Some((nombre, datos))
    }
}

#[derive(Default)]
struct Estado {
    caido: AtomicBool,
    mensajes: Mutex<Vec<Mensaje>>,
    conexiones: AtomicU64,
    rechazos: AtomicU64,
    /// Pausa (ms) antes del saludo de la PRÓXIMA conexión (una vez).
    pausa_saludo_ms: AtomicU64,
}

/// Servidor en `127.0.0.1:<puerto>`.
pub struct ServidorSmtp {
    pub puerto: u16,
    /// CA (PEM) para el cliente.
    pub ca_pem: String,
    estado: Arc<Estado>,
    tarea: tokio::task::JoinHandle<()>,
}

impl Drop for ServidorSmtp {
    fn drop(&mut self) {
        self.tarea.abort();
    }
}

impl ServidorSmtp {
    pub async fn iniciar(usuario: &str, clave: &str) -> Self {
        let (ca_pem, config) = tls();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let escucha = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let puerto = escucha.local_addr().unwrap().port();
        let estado = Arc::new(Estado::default());
        let e = Arc::clone(&estado);
        let esperado = format!("\0{usuario}\0{clave}");
        let tarea = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = escucha.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let e = Arc::clone(&e);
                let esperado = esperado.clone();
                tokio::spawn(async move {
                    e.conexiones.fetch_add(1, Ordering::SeqCst);
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = sesion(tls, &e, &esperado).await;
                    }
                });
            }
        });
        Self {
            puerto,
            ca_pem,
            estado,
            tarea,
        }
    }

    pub fn caer(&self, caido: bool) {
        self.estado.caido.store(caido, Ordering::SeqCst);
    }

    pub fn mensajes(&self) -> Vec<Mensaje> {
        self.estado.mensajes.lock().unwrap().clone()
    }

    pub fn rechazos(&self) -> u64 {
        self.estado.rechazos.load(Ordering::SeqCst)
    }

    pub fn conexiones(&self) -> u64 {
        self.estado.conexiones.load(Ordering::SeqCst)
    }

    /// La próxima conexión espera `ms` antes del saludo `220` (servidor
    /// lento: el cliente queda a mitad del SMTP).
    pub fn pausar_saludo(&self, ms: u64) {
        self.estado.pausa_saludo_ms.store(ms, Ordering::SeqCst);
    }
}

async fn sesion<S: AsyncRead + AsyncWrite + Unpin>(
    s: S,
    e: &Estado,
    esperado: &str,
) -> std::io::Result<()> {
    let mut s = BufReader::new(s);
    if e.caido.load(Ordering::SeqCst) {
        e.rechazos.fetch_add(1, Ordering::SeqCst);
        s.get_mut()
            .write_all(b"421 4.3.2 servicio no disponible\r\n")
            .await?;
        return Ok(());
    }
    let pausa = e.pausa_saludo_ms.swap(0, Ordering::SeqCst);
    if pausa > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(pausa)).await;
    }
    s.get_mut().write_all(b"220 smtp-pruebas ESMTP\r\n").await?;
    let mut autenticado = false;
    let mut de = String::new();
    let mut para = Vec::new();
    let mut linea = String::new();
    loop {
        linea.clear();
        if s.read_line(&mut linea).await? == 0 {
            return Ok(());
        }
        let l = linea.trim_end();
        let mayus = l.to_ascii_uppercase();
        let r: &[u8] = if mayus.starts_with("EHLO") {
            b"250-smtp-pruebas\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n"
        } else if mayus.starts_with("HELO") || mayus.starts_with("NOOP") {
            b"250 OK\r\n"
        } else if mayus.starts_with("AUTH PLAIN ") {
            let b = l.get(11..).unwrap_or_default();
            let ok = base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .is_ok_and(|d| d == esperado.as_bytes());
            autenticado = ok;
            if ok {
                b"235 2.7.0 autenticado\r\n"
            } else {
                b"535 5.7.8 credenciales invalidas\r\n"
            }
        } else if mayus.starts_with("MAIL FROM:") {
            if e.caido.load(Ordering::SeqCst) {
                e.rechazos.fetch_add(1, Ordering::SeqCst);
                b"451 4.3.0 intente mas tarde\r\n"
            } else if !autenticado {
                b"530 5.7.0 autenticacion requerida\r\n"
            } else {
                de = l[10..].trim().to_owned();
                para.clear();
                b"250 OK\r\n"
            }
        } else if mayus.starts_with("RCPT TO:") {
            para.push(l[8..].trim().to_owned());
            b"250 OK\r\n"
        } else if mayus == "DATA" {
            s.get_mut().write_all(b"354 fin con .\r\n").await?;
            let mut datos = Vec::new();
            loop {
                let mut d = Vec::new();
                if s.read_until(b'\n', &mut d).await? == 0 {
                    return Ok(());
                }
                if d == b".\r\n" {
                    break;
                }
                if d.starts_with(b"..") {
                    d.remove(0);
                }
                datos.extend_from_slice(&d);
            }
            e.mensajes.lock().unwrap().push(Mensaje {
                de: de.clone(),
                para: std::mem::take(&mut para),
                datos,
                autenticado,
            });
            b"250 2.0.0 aceptado\r\n"
        } else if mayus == "RSET" {
            para.clear();
            b"250 OK\r\n"
        } else if mayus == "QUIT" {
            s.get_mut().write_all(b"221 adios\r\n").await?;
            return Ok(());
        } else {
            b"502 no implementado\r\n"
        };
        s.get_mut().write_all(r).await?;
        s.get_mut().flush().await?;
    }
}

fn tls() -> (String, rustls::ServerConfig) {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        PKCS_ECDSA_P256_SHA256, SanType,
    };
    let llave_ca = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p_ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    p_ca.distinguished_name
        .push(DnType::CommonName, "CA SMTP DE PRUEBAS");
    p_ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p_ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let c_ca = p_ca.self_signed(&llave_ca).unwrap();
    let emisor = Issuer::new(p_ca, llave_ca);
    let llave = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    p.subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let c = p.signed_by(&llave, &emisor).unwrap();
    let proveedor = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let llave_der = rustls::pki_types::PrivateKeyDer::Pkcs8(llave.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(proveedor)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![c.der().clone()], llave_der)
        .unwrap();
    (c_ca.pem(), config)
}
