//! Certificados X.509: metadatos para XAdES (`IssuerSerial`, `CertDigest`)
//! y validación de la cadena con CRL (reglas ZD02 a ZD07 del anexo 1.9,
//! pág. 633).
//!
//! El análisis usa `x509-parser` y la verificación de firmas `aws-lc-rs`
//! (feature `verify-aws`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};
use x509_parser::revocation_list::CertificateRevocationList;

/// Error de certificados y de su validación.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorCertificado {
    /// DER inválido.
    #[error("certificado X.509 mal formado")]
    MalFormado,
    /// PEM inválido.
    #[error("PEM mal formado")]
    Pem,
    /// Cadena vacía.
    #[error("no hay certificado del firmante")]
    SinCertificado,
    /// Fuera de su periodo de validez en el instante evaluado (ZD02).
    #[error("certificado fuera de su periodo de validez (serial {serial})")]
    NoVigente {
        /// Serial en decimal.
        serial: String,
    },
    /// Revocado según la CRL de su emisor (ZD04).
    #[error("certificado revocado (serial {serial})")]
    Revocado {
        /// Serial en decimal.
        serial: String,
    },
    /// No se llega a una raíz de confianza, o una firma de la cadena no
    /// verifica (ZD05, ZD06).
    #[error("cadena de certificación no confiable")]
    CadenaNoConfiable,
    /// Un emisor de la cadena no es CA o no puede firmar certificados.
    #[error("un emisor de la cadena no es una CA")]
    EmisorNoEsCa,
    /// El certificado del firmante no tiene firma digital y no repudio (ZD07).
    #[error("el certificado no tiene los usos firma digital y no repudio")]
    UsoDeLlave,
    /// CRL inválida, mal firmada o vencida (ZD03).
    #[error("CRL inválida o vencida")]
    CrlInvalida,
    /// Se exigió CRL y no hay una del emisor (ZD03).
    #[error("falta la CRL del emisor")]
    SinCrl,
    /// Llave pública no RSA o de menos de 2048 bits (política de firma,
    /// Regla-2, pág. 648).
    #[error("llave pública no soportada (se exige RSA de 2048 bits o más)")]
    LlaveNoSoportada,
    /// Un certificado de la cadena está firmado con un algoritmo distinto
    /// de sha256/384/512WithRSAEncryption (Regla-2, pág. 648: SHA-1, PSS,
    /// ECDSA, etc. se rechazan).
    #[error("algoritmo de firma del certificado no admitido (se exige sha256/384/512WithRSA)")]
    AlgoritmoNoPermitido,
}

/// OID `rsaEncryption`.
const OID_RSA: &str = "1.2.840.113549.1.1.1";
/// OID sha256/384/512WithRSAEncryption: los únicos admitidos para firmar
/// certificados (Regla-2, pág. 648).
const OID_FIRMA_CERT: [&str; 3] = [
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
];
/// Tamaño mínimo de llave RSA.
pub const BITS_RSA_MINIMO: usize = 2048;

/// Exige llave RSA de al menos [`BITS_RSA_MINIMO`] bits.
fn exigir_llave_rsa(c: &X509Certificate<'_>) -> Result<(), ErrorCertificado> {
    let spki = c.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_RSA {
        return Err(ErrorCertificado::LlaveNoSoportada);
    }
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(r)) if r.key_size() >= BITS_RSA_MINIMO => Ok(()),
        _ => Err(ErrorCertificado::LlaveNoSoportada),
    }
}

/// Exige que el certificado esté firmado con sha256/384/512WithRSA (en
/// ambos campos, `tbsCertificate.signature` y `signatureAlgorithm`).
/// `x509-parser::verify_signature` aceptaría SHA-1, PSS y ECDSA.
fn exigir_algoritmo(c: &X509Certificate<'_>) -> Result<(), ErrorCertificado> {
    let externo = c.signature_algorithm.algorithm.to_id_string();
    let interno = c.tbs_certificate.signature.algorithm.to_id_string();
    if externo == interno && OID_FIRMA_CERT.contains(&externo.as_str()) {
        Ok(())
    } else {
        Err(ErrorCertificado::AlgoritmoNoPermitido)
    }
}

/// Certificado X.509 (DER) con los datos que usa la firma.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificado {
    der: Vec<u8>,
    emisor: String,
    sujeto: String,
    serial: String,
    digest_sha256: [u8; 32],
    no_antes: i64,
    no_despues: i64,
}

/// `Debug` muestra solo serial y emisor: el sujeto de un certificado de
/// persona natural trae nombre y cédula (datos personales, Ley 1581 de
/// 2012).
impl std::fmt::Debug for Certificado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificado")
            .field("serial", &self.serial)
            .field("emisor", &self.emisor)
            .finish_non_exhaustive()
    }
}

fn analizar(der: &[u8]) -> Result<X509Certificate<'_>, ErrorCertificado> {
    match X509Certificate::from_der(der) {
        Ok(([], c)) => Ok(c),
        _ => Err(ErrorCertificado::MalFormado),
    }
}

impl Certificado {
    /// Lee un certificado DER.
    ///
    /// # Errors
    /// [`ErrorCertificado::MalFormado`].
    pub fn desde_der(der: &[u8]) -> Result<Self, ErrorCertificado> {
        let c = analizar(der)?;
        let digest: [u8; 32] = Sha256::digest(der).into();
        Ok(Self {
            emisor: nombre_rfc4514(c.issuer()),
            sujeto: nombre_rfc4514(c.subject()),
            serial: decimal(c.raw_serial()),
            digest_sha256: digest,
            no_antes: c.validity().not_before.timestamp(),
            no_despues: c.validity().not_after.timestamp(),
            der: der.to_vec(),
        })
    }

    /// Lee todos los certificados de un PEM, en orden.
    ///
    /// # Errors
    /// [`ErrorCertificado::Pem`] o [`ErrorCertificado::MalFormado`].
    pub fn desde_pem(pem: &str) -> Result<Vec<Self>, ErrorCertificado> {
        let mut v = Vec::new();
        for (etiqueta, der) in bloques_pem(pem)? {
            if etiqueta == "CERTIFICATE" {
                v.push(Self::desde_der(&der)?);
            }
        }
        Ok(v)
    }

    /// DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// DER en Base64 (para `ds:X509Certificate` y `BinarySecurityToken`).
    #[must_use]
    pub fn base64(&self) -> String {
        B64.encode(&self.der)
    }

    /// Emisor (RFC 4514, para `ds:X509IssuerName`).
    #[must_use]
    pub fn emisor(&self) -> &str {
        &self.emisor
    }

    /// Sujeto (RFC 4514).
    #[must_use]
    pub fn sujeto(&self) -> &str {
        &self.sujeto
    }

    /// Serial en decimal (para `ds:X509SerialNumber`).
    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// SHA-256 del DER (para `xades:CertDigest`).
    #[must_use]
    pub fn digest_sha256(&self) -> &[u8; 32] {
        &self.digest_sha256
    }

    /// `true` si `instante` está dentro de su validez.
    #[must_use]
    pub fn vigente_en(&self, instante: OffsetDateTime) -> bool {
        let t = instante.unix_timestamp();
        self.no_antes <= t && t <= self.no_despues
    }

    /// Inicio de la validez.
    #[must_use]
    pub fn no_antes(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::from_unix_timestamp(self.no_antes).ok()
    }

    /// Fin de la validez.
    #[must_use]
    pub fn no_despues(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::from_unix_timestamp(self.no_despues).ok()
    }

    /// Números de identificación del titular que trae el sujeto, para
    /// compararlos con el NIT (sin DV) o la cédula de quien dice firmar.
    ///
    /// No hay un campo único en el perfil de las ECD colombianas; se leen,
    /// en este orden:
    /// 1. `1.3.6.1.4.1.23267.2.3` (atributo de NIT que usan las ECD
    ///    colombianas, p. ej. Certicámara): NIT **con** DV; se devuelve
    ///    también sin el último dígito si este es el DV correcto.
    /// 2. `serialNumber` (`2.5.4.5`, RFC 5280/X.520): número del titular
    ///    (NIT o cédula); solo dígitos (se quitan guiones y puntos) y, igual,
    ///    también sin el DV si lo trae.
    ///
    /// Si ninguno existe la lista queda vacía (quien llama rechaza).
    #[must_use]
    pub fn identificaciones(&self) -> Vec<String> {
        const OID_NIT_ECD: &str = "1.3.6.1.4.1.23267.2.3";
        const OID_SERIAL_NUMBER: &str = "2.5.4.5";
        let Ok(c) = analizar(&self.der) else {
            return Vec::new();
        };
        let mut v: Vec<String> = Vec::new();
        for oid in [OID_NIT_ECD, OID_SERIAL_NUMBER] {
            for atv in c.subject().iter_attributes() {
                if atv.attr_type().to_id_string() != oid {
                    continue;
                }
                let texto =
                    atv.as_str().ok().map(str::to_owned).unwrap_or_else(|| {
                        String::from_utf8_lossy(atv.attr_value().data).into_owned()
                    });
                let digitos: String = texto.chars().filter(char::is_ascii_digit).collect();
                if digitos.is_empty() || digitos.len() > 20 {
                    continue;
                }
                if let Some((base, dv)) = digitos.split_at_checked(digitos.len() - 1)
                    && !base.is_empty()
                    && dv_nit(base) == dv.parse().ok()
                    && !v.iter().any(|x| x == base)
                {
                    v.push(base.to_owned());
                }
                if !v.contains(&digitos) {
                    v.push(digitos);
                }
            }
        }
        v
    }

    /// Verifica una firma RSA PKCS#1 v1.5 hecha con la llave de este
    /// certificado. `Ok(false)` si la firma no verifica.
    ///
    /// # Errors
    /// [`ErrorCertificado::LlaveNoSoportada`] si la llave no es RSA o es de
    /// menos de 2048 bits (se comprueba antes de verificar).
    pub fn verificar_rsa(
        &self,
        alg: crate::firmador::AlgoritmoFirma,
        mensaje: &[u8],
        firma: &[u8],
    ) -> Result<bool, ErrorCertificado> {
        let c = analizar(&self.der)?;
        exigir_llave_rsa(&c)?;
        let spki = c.public_key();
        let llave = aws_lc_rs::signature::UnparsedPublicKey::new(
            alg.verificacion(),
            &spki.subject_public_key.data,
        );
        Ok(llave.verify(mensaje, firma).is_ok())
    }

    /// `true` si tiene los usos *digitalSignature* y *nonRepudiation*
    /// (política de firma, Regla-2, pág. 648; ZD07).
    #[must_use]
    pub fn uso_firma_no_repudio(&self) -> bool {
        analizar(&self.der)
            .ok()
            .and_then(|c| c.key_usage().ok().flatten().map(|k| *k.value))
            .is_some_and(|k| k.digital_signature() && k.non_repudiation())
    }
}

/// Cadena de certificados: el del firmante primero, luego los intermedios y
/// (opcionalmente) la raíz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadenaCertificados(Vec<Certificado>);

impl CadenaCertificados {
    /// Crea la cadena.
    ///
    /// # Errors
    /// [`ErrorCertificado::SinCertificado`] si está vacía.
    pub fn nueva(certificados: Vec<Certificado>) -> Result<Self, ErrorCertificado> {
        if certificados.is_empty() {
            return Err(ErrorCertificado::SinCertificado);
        }
        Ok(Self(certificados))
    }

    /// Certificado del firmante.
    ///
    /// # Panics
    /// Nunca: la cadena no puede estar vacía.
    #[must_use]
    pub fn firmante(&self) -> &Certificado {
        // `nueva` garantiza al menos un elemento.
        #[allow(clippy::indexing_slicing)]
        &self.0[0]
    }

    /// Todos, en orden.
    #[must_use]
    pub fn certificados(&self) -> &[Certificado] {
        &self.0
    }
}

/// CRL (DER) de un emisor.
#[derive(Clone, PartialEq, Eq)]
pub struct Crl {
    der: Vec<u8>,
}

impl std::fmt::Debug for Crl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crl")
            .field("bytes", &self.der.len())
            .finish()
    }
}

impl Crl {
    /// Lee una CRL DER.
    ///
    /// # Errors
    /// [`ErrorCertificado::CrlInvalida`].
    pub fn desde_der(der: &[u8]) -> Result<Self, ErrorCertificado> {
        match CertificateRevocationList::from_der(der) {
            Ok(([], _)) => Ok(Self { der: der.to_vec() }),
            _ => Err(ErrorCertificado::CrlInvalida),
        }
    }

    /// Lee las CRL de un PEM (`X509 CRL`).
    ///
    /// # Errors
    /// [`ErrorCertificado::Pem`] o [`ErrorCertificado::CrlInvalida`].
    pub fn desde_pem(pem: &str) -> Result<Vec<Self>, ErrorCertificado> {
        let mut v = Vec::new();
        for (etiqueta, der) in bloques_pem(pem)? {
            if etiqueta == "X509 CRL" {
                v.push(Self::desde_der(&der)?);
            }
        }
        Ok(v)
    }

    /// DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM (`X509 CRL`).
    #[must_use]
    pub fn pem(&self) -> String {
        let b = B64.encode(&self.der);
        let mut s = String::from("-----BEGIN X509 CRL-----\n");
        for linea in b.as_bytes().chunks(64) {
            s.push_str(&String::from_utf8_lossy(linea));
            s.push('\n');
        }
        s.push_str("-----END X509 CRL-----\n");
        s
    }

    /// `nextUpdate` (`None` si no trae o no se puede leer).
    #[must_use]
    pub fn siguiente_actualizacion(&self) -> Option<OffsetDateTime> {
        let (_, c) = CertificateRevocationList::from_der(&self.der).ok()?;
        OffsetDateTime::from_unix_timestamp(c.next_update()?.timestamp()).ok()
    }
}

/// DV de un NIT (módulo 11 de la DIAN). `None` si no son solo dígitos o
/// tiene más de 15.
#[must_use]
pub fn dv_nit(nit: &str) -> Option<u8> {
    const PESOS: [u32; 15] = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];
    if nit.is_empty() || nit.len() > PESOS.len() || !nit.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let suma: u32 = nit
        .bytes()
        .rev()
        .zip(PESOS)
        .map(|(b, p)| u32::from(b - b'0') * p)
        .sum();
    let r = suma % 11;
    u8::try_from(if r > 1 { 11 - r } else { r }).ok()
}

/// Ancla de confianza: raíces, intermedios conocidos y CRL.
///
/// No implementa `Default`: [`AnclaConfianza::nueva`] exige CRL (ZD03) y la
/// única forma de no exigirla es [`AnclaConfianza::sin_crl_solo_desarrollo`].
#[derive(Debug, Clone)]
pub struct AnclaConfianza {
    /// Raíces de confianza (en producción: las ECD acreditadas por la ONAC).
    pub raices: Vec<Certificado>,
    /// Intermedios conocidos (además de los que traiga el documento).
    pub intermedios: Vec<Certificado>,
    /// CRL de los emisores; de cada emisor se usa la más reciente vigente.
    pub crls: Vec<Crl>,
    /// Privado: solo los constructores lo fijan.
    exigir_crl: bool,
}

impl AnclaConfianza {
    /// Ancla que **exige** CRL vigente del emisor de cada certificado no
    /// raíz de la cadena (ZD03).
    #[must_use]
    pub fn nueva(raices: Vec<Certificado>, intermedios: Vec<Certificado>, crls: Vec<Crl>) -> Self {
        Self {
            raices,
            intermedios,
            crls,
            exigir_crl: true,
        }
    }

    /// Ancla que **no** exige CRL (si hay alguna del emisor, igual se
    /// revisa). Solo para desarrollo y pruebas: en producción la DIAN
    /// rechaza certificados sin CRL accesible (ZD03).
    #[must_use]
    pub fn sin_crl_solo_desarrollo(
        raices: Vec<Certificado>,
        intermedios: Vec<Certificado>,
    ) -> Self {
        Self {
            raices,
            intermedios,
            crls: Vec::new(),
            exigir_crl: false,
        }
    }

    /// `true` si exige CRL.
    #[must_use]
    pub fn exige_crl(&self) -> bool {
        self.exigir_crl
    }

    /// Valida la cadena de `hoja` en `instante`: firmas, validez, CA y CRL.
    /// Devuelve la cadena construida (hoja → raíz).
    ///
    /// # Errors
    /// [`ErrorCertificado`].
    pub fn validar(
        &self,
        hoja: &Certificado,
        extras: &[Certificado],
        instante: OffsetDateTime,
    ) -> Result<Vec<Certificado>, ErrorCertificado> {
        self.validar_en(hoja, extras, instante, instante)
    }

    /// Como [`AnclaConfianza::validar`], pero con la **vigencia** de la
    /// cadena evaluada en `vigencia` (p. ej. el `SigningTime` de un
    /// documento recibido) y la **CRL** elegida en `crl_en` (la vigente
    /// hoy). Un certificado listado cuenta como revocado solo si su
    /// `revocationDate` es anterior o igual a `vigencia`: una revocación
    /// posterior no invalida una firma anterior.
    ///
    /// # Errors
    /// [`ErrorCertificado`].
    pub fn validar_en(
        &self,
        hoja: &Certificado,
        extras: &[Certificado],
        vigencia: OffsetDateTime,
        crl_en: OffsetDateTime,
    ) -> Result<Vec<Certificado>, ErrorCertificado> {
        let instante = vigencia;
        let mut cadena = vec![hoja.clone()];
        let candidatos: Vec<&Certificado> = self
            .raices
            .iter()
            .chain(self.intermedios.iter())
            .chain(extras.iter())
            .collect();
        for _ in 0..8 {
            let actual = cadena.last().ok_or(ErrorCertificado::SinCertificado)?;
            if !actual.vigente_en(instante) {
                return Err(ErrorCertificado::NoVigente {
                    serial: actual.serial.clone(),
                });
            }
            let c_actual = analizar(&actual.der)?;
            // Regla-2 (pág. 648): RSA >= 2048 en todos, incluida la raíz.
            exigir_llave_rsa(&c_actual)?;
            // ¿Es ella misma una raíz de confianza? Su autofirma nunca se
            // verifica (el ancla se confía por configuración), así que su
            // algoritmo no se exige: hay raíces antiguas autofirmadas con
            // SHA-1. La Regla-2 aplica a las firmas que sí se verifican.
            if self.raices.iter().any(|r| r.der == actual.der) {
                return Ok(cadena);
            }
            // Firma del emisor sobre este certificado (hoja o intermedio,
            // también la de la raíz sobre una subordinada): solo SHA-2.
            exigir_algoritmo(&c_actual)?;
            let mut siguiente = None;
            for cand in &candidatos {
                if cand.der == actual.der {
                    continue;
                }
                let c_cand = analizar(&cand.der)?;
                if c_cand.subject().as_raw() != c_actual.issuer().as_raw() {
                    continue;
                }
                // Emisor con llave débil: error explícito, no "no confiable".
                exigir_llave_rsa(&c_cand)?;
                if c_actual.verify_signature(Some(c_cand.public_key())).is_ok() {
                    siguiente = Some((*cand).clone());
                    break;
                }
            }
            let emisor = siguiente.ok_or(ErrorCertificado::CadenaNoConfiable)?;
            let c_emisor = analizar(&emisor.der)?;
            let ku_ok = c_emisor
                .key_usage()
                .ok()
                .flatten()
                .is_none_or(|k| k.value.key_cert_sign());
            if !c_emisor.is_ca() || !ku_ok {
                return Err(ErrorCertificado::EmisorNoEsCa);
            }
            self.revisar_crl(&c_actual, &c_emisor, crl_en, vigencia)?;
            cadena.push(emisor);
        }
        Err(ErrorCertificado::CadenaNoConfiable)
    }

    /// Revisa `cert` contra la CRL de `emisor`. De las CRL del emisor se usa
    /// la **más reciente vigente**: firma válida del emisor, `thisUpdate`
    /// <= instante <= `nextUpdate` (sin `nextUpdate` no es vigente). Si hay
    /// CRL del emisor pero ninguna vigente: [`ErrorCertificado::CrlInvalida`].
    fn revisar_crl(
        &self,
        cert: &X509Certificate<'_>,
        emisor: &X509Certificate<'_>,
        instante: OffsetDateTime,
        revocado_hasta: OffsetDateTime,
    ) -> Result<(), ErrorCertificado> {
        let t = instante.unix_timestamp();
        let t_rev = revocado_hasta.unix_timestamp();
        let mut hay_del_emisor = false;
        let mut elegida: Option<(i64, CertificateRevocationList<'_>)> = None;
        for crl in &self.crls {
            let Ok((_, c)) = CertificateRevocationList::from_der(&crl.der) else {
                return Err(ErrorCertificado::CrlInvalida);
            };
            if c.issuer().as_raw() != emisor.subject().as_raw() {
                continue;
            }
            hay_del_emisor = true;
            if c.verify_signature(emisor.public_key()).is_err() {
                continue;
            }
            let desde = c.last_update().timestamp();
            let Some(hasta) = c.next_update().map(|n| n.timestamp()) else {
                continue;
            };
            if desde > t || hasta < t {
                continue;
            }
            if elegida.as_ref().is_none_or(|(d, _)| desde > *d) {
                elegida = Some((desde, c));
            }
        }
        let Some((_, c)) = elegida else {
            if hay_del_emisor {
                return Err(ErrorCertificado::CrlInvalida);
            }
            if self.exigir_crl {
                return Err(ErrorCertificado::SinCrl);
            }
            return Ok(());
        };
        let serial = sin_ceros(cert.raw_serial());
        if c.iter_revoked_certificates()
            .any(|r| sin_ceros(r.raw_serial()) == serial && r.revocation_date.timestamp() <= t_rev)
        {
            return Err(ErrorCertificado::Revocado {
                serial: decimal(cert.raw_serial()),
            });
        }
        Ok(())
    }
}

fn sin_ceros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b.get(i..).unwrap_or_default()
}

/// Entero sin signo big-endian a decimal.
#[must_use]
pub fn decimal(be: &[u8]) -> String {
    let mut num: Vec<u8> = sin_ceros(be).to_vec();
    if num.is_empty() {
        return "0".to_owned();
    }
    let mut digitos = Vec::new();
    while !num.is_empty() {
        let mut resto: u32 = 0;
        let mut cociente = Vec::with_capacity(num.len());
        for &b in &num {
            let acc = (resto << 8) | u32::from(b);
            let q = acc / 10;
            resto = acc % 10;
            if !(cociente.is_empty() && q == 0) {
                cociente.push(u8::try_from(q).unwrap_or(0));
            }
        }
        digitos.push(b'0' + u8::try_from(resto).unwrap_or(0));
        num = cociente;
    }
    digitos.reverse();
    String::from_utf8(digitos).unwrap_or_default()
}

fn nombre_corto(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

fn escapar_rfc4514(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        let especial = matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (i == 0 && (c == '#' || c == ' '))
            || (i + 1 == n && c == ' ');
        if c == '\0' {
            s.push_str("\\00");
            continue;
        }
        if especial {
            s.push('\\');
        }
        s.push(c);
    }
    s
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn longitud_der(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![u8::try_from(n).unwrap_or(0)];
    }
    let bytes: Vec<u8> = n
        .to_be_bytes()
        .iter()
        .copied()
        .skip_while(|&b| b == 0)
        .collect();
    let mut v = vec![0x80 | u8::try_from(bytes.len()).unwrap_or(0)];
    v.extend(bytes);
    v
}

/// Nombre X.500 en RFC 4514 (de la última RDN a la primera, `,` sin
/// espacios). Tipos sin nombre corto como OID con el valor DER en `#hex`
/// (por ejemplo `2.5.4.5=#130939...`).
#[must_use]
pub fn nombre_rfc4514(n: &X509Name<'_>) -> String {
    let rdns: Vec<String> = n
        .iter()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let oid = atv.attr_type().to_id_string();
                    match (nombre_corto(&oid), atv.as_str()) {
                        (Some(corto), Ok(v)) => format!("{corto}={}", escapar_rfc4514(v)),
                        _ => {
                            let valor = atv.attr_value();
                            let tag = valor.tag().0;
                            let mut der = vec![u8::try_from(tag).unwrap_or(0x04)];
                            der.extend(longitud_der(valor.data.len()));
                            der.extend_from_slice(valor.data);
                            format!("{oid}=#{}", hex(&der))
                        }
                    }
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(",")
}

fn bloques_pem(pem: &str) -> Result<Vec<(String, Vec<u8>)>, ErrorCertificado> {
    let mut v = Vec::new();
    let mut lineas = pem.lines();
    while let Some(l) = lineas.next() {
        let l = l.trim();
        let Some(etiqueta) = l
            .strip_prefix("-----BEGIN ")
            .and_then(|x| x.strip_suffix("-----"))
        else {
            continue;
        };
        let fin = format!("-----END {etiqueta}-----");
        let mut b64 = String::new();
        let mut cerrado = false;
        for l in lineas.by_ref() {
            let l = l.trim();
            if l == fin {
                cerrado = true;
                break;
            }
            b64.push_str(l);
        }
        if !cerrado {
            return Err(ErrorCertificado::Pem);
        }
        let der = B64
            .decode(b64.as_bytes())
            .map_err(|_| ErrorCertificado::Pem)?;
        v.push((etiqueta.to_owned(), der));
    }
    Ok(v)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pruebas {
    use super::*;

    #[test]
    fn decimal_de_big_endian() {
        assert_eq!(decimal(&[]), "0");
        assert_eq!(decimal(&[0, 0]), "0");
        assert_eq!(decimal(&[0x01, 0x00]), "256");
        assert_eq!(decimal(&[0xff; 8]), u64::MAX.to_string());
        // 2^64 = 18446744073709551616
        assert_eq!(
            decimal(&[1, 0, 0, 0, 0, 0, 0, 0, 0]),
            "18446744073709551616"
        );
        assert_eq!(
            decimal(&0x6C0A_99C1_2E7D_5A62u64.to_be_bytes()),
            0x6C0A_99C1_2E7D_5A62u64.to_string()
        );
    }

    #[test]
    fn escapes_rfc4514() {
        assert_eq!(escapar_rfc4514("A, B+C"), "A\\, B\\+C");
        assert_eq!(escapar_rfc4514("#x "), "\\#x\\ ");
        assert_eq!(escapar_rfc4514("S.A.S."), "S.A.S.");
    }

    #[test]
    fn longitudes_der() {
        assert_eq!(longitud_der(5), vec![5]);
        assert_eq!(longitud_der(200), vec![0x81, 200]);
        assert_eq!(longitud_der(300), vec![0x82, 1, 44]);
    }

    #[test]
    fn pem_mal_formado() {
        assert_eq!(
            Certificado::desde_pem("-----BEGIN CERTIFICATE-----\nAAA"),
            Err(ErrorCertificado::Pem)
        );
        assert_eq!(
            Certificado::desde_der(b"x"),
            Err(ErrorCertificado::MalFormado)
        );
    }
}
