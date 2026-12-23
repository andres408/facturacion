//! PKI de prueba en memoria (feature `pruebas`): **solo** pruebas,
//! benchmarks y el paso `firma` del CI. Nunca en binarios.
//!
//! Las llaves RSA-2048 se generan al vuelo con aws-lc-rs (rcgen) y nunca se
//! escriben en disco; solo se exportan certificados y CRL (públicos) para
//! `xmlsec1`. Nada de esto se versiona (gitleaks y `.gitignore` lo cuidan).
//!
//! Estructura, como la de una ECD colombiana acreditada por la ONAC:
//!
//! ```text
//! AC RAIZ DE PRUEBAS FE (autofirmada, CRL vacía)
//! └── AC SUBORDINADA DE PRUEBAS FE (CA, pathlen 0, CRL)
//!     ├── firmante vigente   (persona jurídica, NIT ficticio, digitalSignature + nonRepudiation)
//!     ├── firmante vencido   (2020-2021)
//!     ├── firmante revocado  (en la CRL de la subordinada)
//!     └── firmante sin no repudio (solo digitalSignature)
//! ```

use std::sync::OnceLock;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, RevocationReason, RevokedCertParams, SanType,
};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::firmador::{AlgoritmoFirma, FirmadorMemoria};
use crate::x509::{AnclaConfianza, CadenaCertificados, Certificado, Crl};

/// Instante dentro de la validez del certificado vencido (para firmar con
/// él un documento "antiguo").
pub const INSTANTE_VENCIDO: OffsetDateTime = datetime!(2020-06-01 10:00:00 -5);

/// Un firmante de prueba: llave PKCS#8 (en memoria) y certificado.
pub struct FirmantePrueba {
    pkcs8: Zeroizing<Vec<u8>>,
    /// Certificado.
    pub certificado: Certificado,
}

/// PKI de prueba.
pub struct PkiPruebas {
    /// Raíz.
    pub raiz: Certificado,
    /// Subordinada.
    pub subordinada: Certificado,
    /// CRL de la subordinada (revoca a [`PkiPruebas::revocado`]).
    pub crl: Crl,
    /// CRL de la raíz (vacía: la subordinada no está revocada).
    pub crl_raiz: Crl,
    /// PEM de la raíz.
    pub raiz_pem: String,
    /// PEM de la subordinada.
    pub subordinada_pem: String,
    /// PEM de las dos CRL (subordinada y raíz).
    pub crl_pem: String,
    /// Firmante vigente.
    pub vigente: FirmantePrueba,
    /// Firmante vencido.
    pub vencido: FirmantePrueba,
    /// Firmante revocado.
    pub revocado: FirmantePrueba,
    /// Firmante sin `nonRepudiation`.
    pub sin_no_repudio: FirmantePrueba,
    /// La subordinada como emisora (para [`PkiPruebas::certificar_csr`]).
    emisor: Issuer<'static, KeyPair>,
}

/// Error de la PKI de prueba (solo pruebas).
#[derive(Debug, thiserror::Error)]
#[error("PKI de prueba: {0}")]
pub struct ErrorPki(String);

fn e<E: std::fmt::Display>(x: E) -> ErrorPki {
    ErrorPki(x.to_string())
}

fn nombre(cn: &str) -> Result<DistinguishedName, ErrorPki> {
    let mut n = DistinguishedName::new();
    n.push(
        DnType::CountryName,
        DnValue::PrintableString("CO".try_into().map_err(e)?),
    );
    n.push(DnType::OrganizationName, "PKI DE PRUEBAS FE");
    n.push(DnType::OrganizationalUnitName, "SOLO PRUEBAS - SIN VALIDEZ");
    n.push(DnType::CommonName, cn);
    Ok(n)
}

fn ca(cn: &str, raiz: bool) -> Result<CertificateParams, ErrorPki> {
    let mut p = CertificateParams::default();
    p.distinguished_name = nombre(cn)?;
    p.not_before = datetime!(2019-01-01 00:00:00 UTC);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
    p.is_ca = IsCa::Ca(if raiz {
        BasicConstraints::Unconstrained
    } else {
        BasicConstraints::Constrained(0)
    });
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.serial_number = Some(
        if raiz {
            vec![0x11, 0x01]
        } else {
            vec![0x22, 0x02]
        }
        .into(),
    );
    p.use_authority_key_identifier_extension = !raiz;
    p.key_identifier_method = KeyIdMethod::Sha256;
    Ok(p)
}

fn firmante(
    cn: &str,
    serial: Vec<u8>,
    desde: OffsetDateTime,
    hasta: OffsetDateTime,
    no_repudio: bool,
) -> Result<CertificateParams, ErrorPki> {
    firmante_de(
        cn,
        serial,
        desde,
        hasta,
        no_repudio,
        &Titular::Nit("900000001"),
    )
}

/// Titular del certificado de un firmante de prueba.
#[derive(Debug, Clone, Copy)]
pub enum Titular<'a> {
    /// Persona jurídica: `serialNumber` = NIT y el atributo de NIT de las
    /// ECD (`1.3.6.1.4.1.23267.2.3`) = NIT + DV.
    Nit(&'a str),
    /// Persona natural: `serialNumber` = cédula.
    Cedula(&'a str),
}

fn firmante_de(
    cn: &str,
    serial: Vec<u8>,
    desde: OffsetDateTime,
    hasta: OffsetDateTime,
    no_repudio: bool,
    titular: &Titular<'_>,
) -> Result<CertificateParams, ErrorPki> {
    let mut n = DistinguishedName::new();
    n.push(
        DnType::CountryName,
        DnValue::PrintableString("CO".try_into().map_err(e)?),
    );
    n.push(DnType::StateOrProvinceName, "BOGOTA D.C.");
    n.push(DnType::LocalityName, "BOGOTA D.C.");
    n.push(DnType::OrganizationName, "EMPRESA DE PRUEBAS S.A.S.");
    n.push(DnType::OrganizationalUnitName, "FACTURACION ELECTRONICA");
    // serialNumber (2.5.4.5) y el atributo de NIT de las ECD colombianas
    // (1.3.6.1.4.1.23267.2.3): identificaciones ficticias.
    let (numero, nit_con_dv) = match *titular {
        Titular::Nit(n) => (
            n,
            Some(format!(
                "{n}{}",
                crate::x509::dv_nit(n).ok_or_else(|| ErrorPki("NIT de prueba".into()))?
            )),
        ),
        Titular::Cedula(c) => (c, None),
    };
    n.push(
        DnType::CustomDnType(vec![2, 5, 4, 5]),
        DnValue::PrintableString(numero.try_into().map_err(e)?),
    );
    if let Some(nit) = nit_con_dv {
        n.push(
            DnType::CustomDnType(vec![1, 3, 6, 1, 4, 1, 23267, 2, 3]),
            DnValue::PrintableString(nit.as_str().try_into().map_err(e)?),
        );
    }
    n.push(DnType::CommonName, cn);
    let mut p = CertificateParams::default();
    p.distinguished_name = n;
    p.not_before = desde;
    p.not_after = hasta;
    p.serial_number = Some(serial.into());
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = if no_repudio {
        vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
            KeyUsagePurpose::KeyEncipherment,
        ]
    } else {
        vec![KeyUsagePurpose::DigitalSignature]
    };
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::EmailProtection,
    ];
    p.subject_alt_names = vec![SanType::Rfc822Name(
        "facturacion@pruebas.invalid".try_into().map_err(e)?,
    )];
    p.crl_distribution_points = vec![CrlDistributionPoint {
        uris: vec!["http://crl.pruebas.invalid/subordinada.crl".to_owned()],
    }];
    p.use_authority_key_identifier_extension = true;
    Ok(p)
}

fn emitir(p: &CertificateParams, emisor: &Issuer<'_, KeyPair>) -> Result<FirmantePrueba, ErrorPki> {
    let llave = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(e)?;
    let cert = p.signed_by(&llave, emisor).map_err(e)?;
    Ok(FirmantePrueba {
        pkcs8: Zeroizing::new(llave.serialize_der()),
        certificado: Certificado::desde_der(cert.der()).map_err(e)?,
    })
}

impl PkiPruebas {
    /// Genera una PKI nueva (5 llaves RSA-2048; ~1 s).
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn nueva() -> Result<Self, ErrorPki> {
        let ahora = OffsetDateTime::now_utc();
        let desde = datetime!(2020-01-01 00:00:00 UTC);
        let hasta = ahora + Duration::days(730);

        let llave_raiz = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(e)?;
        let p_raiz = ca("AC RAIZ DE PRUEBAS FE", true)?;
        let c_raiz = p_raiz.self_signed(&llave_raiz).map_err(e)?;
        let raiz = Issuer::new(p_raiz, llave_raiz);

        let llave_sub = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(e)?;
        let p_sub = ca("AC SUBORDINADA DE PRUEBAS FE", false)?;
        let c_sub = p_sub.signed_by(&llave_sub, &raiz).map_err(e)?;
        let sub = Issuer::new(p_sub, llave_sub);

        let vigente = emitir(
            &firmante(
                "EMPRESA DE PRUEBAS S.A.S.",
                vec![0x3A, 0x01, 0x02, 0x03],
                desde,
                hasta,
                true,
            )?,
            &sub,
        )?;
        let vencido = emitir(
            &firmante(
                "EMPRESA DE PRUEBAS S.A.S. (VENCIDO)",
                vec![0x3A, 0x0E, 0x0E],
                desde,
                datetime!(2021-01-01 00:00:00 UTC),
                true,
            )?,
            &sub,
        )?;
        let revocado = emitir(
            &firmante(
                "EMPRESA DE PRUEBAS S.A.S. (REVOCADO)",
                vec![0x3A, 0x0F, 0x0F],
                desde,
                hasta,
                true,
            )?,
            &sub,
        )?;
        let sin_no_repudio = emitir(
            &firmante(
                "EMPRESA DE PRUEBAS S.A.S. (SIN NO REPUDIO)",
                vec![0x3A, 0x0A],
                desde,
                hasta,
                false,
            )?,
            &sub,
        )?;

        let crl = CertificateRevocationListParams {
            this_update: ahora - Duration::hours(1),
            next_update: ahora + Duration::days(30),
            crl_number: vec![0x01].into(),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: vec![0x3A, 0x0F, 0x0F].into(),
                revocation_time: ahora - Duration::days(1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&sub)
        .map_err(e)?;
        let crl_raiz = CertificateRevocationListParams {
            this_update: ahora - Duration::hours(1),
            next_update: ahora + Duration::days(30),
            crl_number: vec![0x01].into(),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&raiz)
        .map_err(e)?;

        Ok(Self {
            raiz: Certificado::desde_der(c_raiz.der()).map_err(e)?,
            subordinada: Certificado::desde_der(c_sub.der()).map_err(e)?,
            crl: Crl::desde_der(crl.der()).map_err(e)?,
            crl_raiz: Crl::desde_der(crl_raiz.der()).map_err(e)?,
            raiz_pem: c_raiz.pem(),
            subordinada_pem: c_sub.pem(),
            crl_pem: format!("{}{}", crl.pem().map_err(e)?, crl_raiz.pem().map_err(e)?),
            vigente,
            vencido,
            revocado,
            sin_no_repudio,
            emisor: sub,
        })
    }

    /// PKI compartida por todas las pruebas del proceso.
    ///
    /// # Panics
    /// Si no se puede generar (solo pruebas).
    #[allow(clippy::expect_used)]
    pub fn global() -> &'static Self {
        static PKI: OnceLock<PkiPruebas> = OnceLock::new();
        PKI.get_or_init(|| Self::nueva().expect("PKI de prueba"))
    }

    /// Certifica con la subordinada la llave de un CSR externo (p. ej. el de
    /// `POST /v1/transit/keys/<llave>/csr` de Vault), con el DN y los usos
    /// del firmante vigente. Devuelve el certificado y su PEM.
    ///
    /// # Errors
    /// [`ErrorPki`] si el CSR no es válido.
    pub fn certificar_csr(
        &self,
        csr_pem: &str,
        nombre: &str,
    ) -> Result<(Certificado, String), ErrorPki> {
        let mut req = rcgen::CertificateSigningRequestParams::from_pem(csr_pem).map_err(e)?;
        let ahora = OffsetDateTime::now_utc();
        req.params = firmante(
            nombre,
            vec![0x3A, 0x7A, 0x01],
            ahora - Duration::hours(1),
            ahora + Duration::days(30),
            true,
        )?;
        let c = req.signed_by(&self.emisor).map_err(e)?;
        Ok((Certificado::desde_der(c.der()).map_err(e)?, c.pem()))
    }

    /// Firmante vigente nuevo (llave propia) para `titular`: p. ej. el
    /// proveedor de una factura recibida o el adquirente que firma un
    /// evento. Serial aleatorio; ~0,1 s por la llave RSA.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn firmante_de(&self, titular: &Titular<'_>) -> Result<FirmantePrueba, ErrorPki> {
        let ahora = OffsetDateTime::now_utc();
        let mut serial = vec![0x3B];
        serial.extend_from_slice(&ahora.unix_timestamp_nanos().to_be_bytes()[8..]);
        let cn = match titular {
            Titular::Nit(n) | Titular::Cedula(n) => format!("TITULAR DE PRUEBAS {n}"),
        };
        emitir(
            &firmante_de(
                &cn,
                serial,
                datetime!(2020-01-01 00:00:00 UTC),
                ahora + Duration::days(730),
                true,
                titular,
            )?,
            &self.emisor,
        )
    }

    /// CRL de la subordinada con fechas y seriales revocados a elección.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn crl_subordinada(
        &self,
        this_update: OffsetDateTime,
        next_update: OffsetDateTime,
        revocados: &[&[u8]],
    ) -> Result<Crl, ErrorPki> {
        let crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: vec![0x02].into(),
            issuing_distribution_point: None,
            revoked_certs: revocados
                .iter()
                .map(|s| RevokedCertParams {
                    serial_number: s.to_vec().into(),
                    revocation_time: this_update,
                    reason_code: Some(RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.emisor)
        .map_err(e)?;
        Crl::desde_der(crl.der()).map_err(e)
    }

    /// Cadena firmante → subordinada → raíz.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn cadena(&self, f: &FirmantePrueba) -> Result<CadenaCertificados, ErrorPki> {
        CadenaCertificados::nueva(vec![
            f.certificado.clone(),
            self.subordinada.clone(),
            self.raiz.clone(),
        ])
        .map_err(e)
    }

    /// Firmador en memoria para `f`.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn firmador(&self, f: &FirmantePrueba) -> Result<FirmadorMemoria, ErrorPki> {
        self.firmador_con(f, AlgoritmoFirma::RsaSha256)
    }

    /// Firmador en memoria para `f` con otro algoritmo.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn firmador_con(
        &self,
        f: &FirmantePrueba,
        algoritmo: AlgoritmoFirma,
    ) -> Result<FirmadorMemoria, ErrorPki> {
        FirmadorMemoria::nuevo(&f.pkcs8, self.cadena(f)?, algoritmo).map_err(e)
    }

    /// `.p12` (PBES2 AES-256 + HMAC-SHA256) con la llave y la cadena de `f`,
    /// en memoria.
    ///
    /// # Errors
    /// [`ErrorPki`].
    pub fn p12(&self, f: &FirmantePrueba, contrasena: &str) -> Result<Vec<u8>, ErrorPki> {
        use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
        let certs = [&f.certificado, &self.subordinada, &self.raiz]
            .iter()
            .map(|c| Certificate::from_der(c.der()).map_err(e))
            .collect::<Result<Vec<_>, _>>()?;
        let cadena = PrivateKeyChain::new(
            f.certificado.digest_sha256().to_vec(),
            PrivateKey::from_der(&f.pkcs8).map_err(e)?,
            certs,
        );
        let mut ks = KeyStore::new();
        ks.add_entry("firmante", KeyStoreEntry::PrivateKeyChain(cadena));
        ks.writer(contrasena).write().map_err(e)
    }

    /// Ancla con la raíz, la subordinada y las dos CRL (exige CRL).
    #[must_use]
    pub fn ancla(&self) -> AnclaConfianza {
        AnclaConfianza::nueva(
            vec![self.raiz.clone()],
            vec![self.subordinada.clone()],
            vec![self.crl.clone(), self.crl_raiz.clone()],
        )
    }
}
