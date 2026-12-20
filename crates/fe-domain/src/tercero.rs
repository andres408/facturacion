//! Emisor y adquirente: identificación (con DV del NIT), régimen,
//! responsabilidades fiscales y dirección DANE.
//!
//! `Debug` oculta los datos personales (número, nombre, dirección y correo)
//! para que no lleguen a los logs por accidente.

use serde::{Deserialize, Serialize};

use crate::catalogos::{
    Departamento, Municipio, Pais, RegimenTributario, ResponsabilidadFiscal,
    TipoDocumentoIdentidad, TipoOrganizacion,
};
use crate::error::ErrorDominio;

/// Pesos del algoritmo DIAN para el dígito de verificación, desde el dígito
/// menos significativo.
const PESOS_DV: [u32; 15] = [3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71];

/// Calcula el dígito de verificación de un NIT (módulo 11, DIAN).
///
/// Devuelve `None` si `nit` está vacío, tiene más de 15 dígitos o contiene
/// algo distinto de dígitos ASCII.
#[must_use]
pub fn calcular_dv(nit: &str) -> Option<u8> {
    if nit.is_empty() || nit.len() > PESOS_DV.len() {
        return None;
    }
    let mut suma: u32 = 0;
    for (c, peso) in nit.bytes().rev().zip(PESOS_DV) {
        if !c.is_ascii_digit() {
            return None;
        }
        suma = suma.checked_add(u32::from(c - b'0').checked_mul(peso)?)?;
    }
    let residuo = u8::try_from(suma % 11).ok()?;
    Some(if residuo > 1 { 11 - residuo } else { residuo })
}

/// Documento de identificación validado.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "IdentificacionSinValidar")]
pub struct Identificacion {
    tipo: TipoDocumentoIdentidad,
    numero: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    dv: Option<u8>,
}

/// Forma serializada de [`Identificacion`] antes de validar.
#[derive(Deserialize)]
struct IdentificacionSinValidar {
    tipo: TipoDocumentoIdentidad,
    numero: String,
    #[serde(default)]
    dv: Option<u8>,
}

impl TryFrom<IdentificacionSinValidar> for Identificacion {
    type Error = ErrorDominio;
    fn try_from(v: IdentificacionSinValidar) -> Result<Self, Self::Error> {
        Self::nueva(v.tipo, &v.numero, v.dv)
    }
}

impl Identificacion {
    /// Valida y construye una identificación.
    ///
    /// - NIT (`31`): solo dígitos (1 a 15) y DV obligatorio y correcto.
    /// - Tipos numéricos (`10`, `11`, `12`, `13`, `91`): solo dígitos, 1 a 15.
    /// - Resto: letras, dígitos y `-`, 1 a 20.
    /// - El DV solo se admite con NIT.
    ///
    /// # Errors
    /// [`ErrorDominio::IdentificacionInvalida`], [`ErrorDominio::DvFaltante`] o
    /// [`ErrorDominio::DvIncorrecto`].
    pub fn nueva(
        tipo: TipoDocumentoIdentidad,
        numero: &str,
        dv: Option<u8>,
    ) -> Result<Self, ErrorDominio> {
        use TipoDocumentoIdentidad as T;
        let invalida = || ErrorDominio::IdentificacionInvalida {
            tipo: tipo.as_code(),
        };
        let numerico = matches!(
            tipo,
            T::Nit
                | T::CertificadoNacidoVivo
                | T::RegistroCivil
                | T::TarjetaIdentidad
                | T::CedulaCiudadania
                | T::Nuip
        );
        let valido = if numerico {
            (1..=15).contains(&numero.len()) && numero.bytes().all(|b| b.is_ascii_digit())
        } else {
            (1..=20).contains(&numero.len())
                && numero
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !valido {
            return Err(invalida());
        }
        if tipo == T::Nit {
            let dv = dv.ok_or(ErrorDominio::DvFaltante)?;
            let esperado = calcular_dv(numero).ok_or_else(invalida)?;
            if dv != esperado {
                return Err(ErrorDominio::DvIncorrecto { esperado });
            }
        } else if dv.is_some() {
            return Err(invalida());
        }
        Ok(Self {
            tipo,
            numero: numero.to_owned(),
            dv,
        })
    }

    /// Tipo de documento (`@schemeName`).
    #[must_use]
    pub const fn tipo(&self) -> TipoDocumentoIdentidad {
        self.tipo
    }

    /// Número sin DV.
    #[must_use]
    pub fn numero(&self) -> &str {
        &self.numero
    }

    /// Dígito de verificación (`@schemeID`), solo para NIT.
    #[must_use]
    pub const fn dv(&self) -> Option<u8> {
        self.dv
    }
}

impl std::fmt::Debug for Identificacion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identificacion")
            .field("tipo", &self.tipo)
            .field("numero", &"[REDACTADO]")
            .finish_non_exhaustive()
    }
}

/// Dirección (`cac:Address`). En Colombia, municipio y departamento DANE.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Direccion {
    /// País (`cac:Country/cbc:IdentificationCode`).
    pub pais: Pais,
    /// Departamento (`cbc:CountrySubentityCode`); obligatorio en Colombia.
    pub departamento: Option<Departamento>,
    /// Municipio DANE (`cbc:ID`); obligatorio en Colombia.
    pub municipio: Option<Municipio>,
    /// Línea de dirección (`cac:AddressLine/cbc:Line`).
    pub linea: String,
    /// Código postal (`cbc:PostalZone`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codigo_postal: Option<String>,
}

impl Direccion {
    /// Valida la coherencia país / departamento / municipio.
    ///
    /// # Errors
    /// [`ErrorDominio::DireccionIncoherente`],
    /// [`ErrorDominio::MunicipioFueraDeDepartamento`] o [`ErrorDominio::Vacio`].
    pub fn validar(&self) -> Result<(), ErrorDominio> {
        if self.linea.trim().is_empty() {
            return Err(ErrorDominio::Vacio {
                campo: "Address/AddressLine",
            });
        }
        let incoherente = ErrorDominio::DireccionIncoherente {
            pais: self.pais.as_code(),
        };
        match (self.pais == Pais::CO, self.departamento, self.municipio) {
            (true, Some(d), Some(m)) => {
                if m.departamento() == Some(d) {
                    Ok(())
                } else {
                    Err(ErrorDominio::MunicipioFueraDeDepartamento {
                        municipio: m.as_code(),
                        departamento: d.as_code(),
                    })
                }
            }
            (false, None, None) => Ok(()),
            _ => Err(incoherente),
        }
    }
}

impl std::fmt::Debug for Direccion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Direccion")
            .field("pais", &self.pais)
            .field("departamento", &self.departamento)
            .field("municipio", &self.municipio)
            .finish_non_exhaustive()
    }
}

/// Emisor o adquirente.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tercero {
    /// Persona jurídica o natural (`cbc:AdditionalAccountID`).
    pub tipo_organizacion: TipoOrganizacion,
    /// Documento de identificación.
    pub identificacion: Identificacion,
    /// Nombre o razón social (`cbc:RegistrationName`).
    pub razon_social: String,
    /// Tributo del tercero en `PartyTaxScheme` (§13.2.6.2).
    pub regimen: RegimenTributario,
    /// Responsabilidades fiscales (`cbc:TaxLevelCode`), al menos una.
    pub responsabilidades: Vec<ResponsabilidadFiscal>,
    /// Dirección fiscal; obligatoria para el emisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direccion: Option<Direccion>,
    /// Correo electrónico de contacto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correo: Option<String>,
}

impl Tercero {
    /// Valida nombre, responsabilidades y dirección (la identificación ya
    /// está validada por construcción).
    ///
    /// # Errors
    /// [`ErrorDominio::Vacio`] o los errores de [`Direccion::validar`].
    pub fn validar(&self) -> Result<(), ErrorDominio> {
        if self.razon_social.trim().is_empty() {
            return Err(ErrorDominio::Vacio {
                campo: "RegistrationName",
            });
        }
        if self.responsabilidades.is_empty() {
            return Err(ErrorDominio::Vacio {
                campo: "TaxLevelCode",
            });
        }
        if let Some(d) = &self.direccion {
            d.validar()?;
        }
        if let Some(c) = &self.correo
            && !correo_valido(c)
        {
            return Err(ErrorDominio::CorreoInvalido);
        }
        Ok(())
    }

    /// Como [`Tercero::validar`], y además exige dirección (emisor).
    ///
    /// # Errors
    /// Los de [`Tercero::validar`] o [`ErrorDominio::Vacio`] si falta la dirección.
    pub fn validar_como_emisor(&self) -> Result<(), ErrorDominio> {
        self.validar()?;
        if self.direccion.is_none() {
            return Err(ErrorDominio::Vacio {
                campo: "AccountingSupplierParty/Address",
            });
        }
        Ok(())
    }
}

/// Nombre de dominio DNS en ASCII: 2 o más etiquetas de 1 a 63 caracteres
/// `[A-Za-z0-9-]` (sin guion al inicio ni al final), hasta 253 en total y
/// TLD no numérico. Sin IP literales.
#[must_use]
pub fn dominio_valido(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    let etiquetas: Vec<&str> = d.split('.').collect();
    if etiquetas.len() < 2 {
        return false;
    }
    let ok = etiquetas.iter().all(|e| {
        !e.is_empty()
            && e.len() <= 63
            && !e.starts_with('-')
            && !e.ends_with('-')
            && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    ok && etiquetas
        .last()
        .is_some_and(|t| !t.bytes().all(|b| b.is_ascii_digit()))
}

/// Dirección de correo para entregar el documento (anexo §9.1): forma
/// `parte-local@dominio` conservadora (RFC 5321/5322 sin comillas,
/// comentarios ni IP literales): parte local de 1 a 64 caracteres
/// `atext` y puntos (no al inicio, al final ni seguidos), dominio según
/// [`dominio_valido`] y 254 caracteres como máximo.
#[must_use]
pub fn correo_valido(c: &str) -> bool {
    if c.len() > 254 {
        return false;
    }
    let Some((local, dominio)) = c.rsplit_once('@') else {
        return false;
    };
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+/=?^_`{|}~-".contains(&b);
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.bytes().all(|b| b == b'.' || atext(b))
        && dominio_valido(dominio)
}

impl std::fmt::Debug for Tercero {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tercero")
            .field("tipo_organizacion", &self.tipo_organizacion)
            .field("identificacion", &self.identificacion)
            .field("regimen", &self.regimen)
            .field("responsabilidades", &self.responsabilidades)
            .field("direccion", &self.direccion)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn correos_y_dominios() {
        for c in [
            "persona@example.com",
            "a.b+c_d@sub.example.co",
            "x@e-x.com.co",
        ] {
            assert!(correo_valido(c), "{c}");
        }
        for c in [
            "",
            "sin-arroba",
            "@example.com",
            "a@",
            "a@b",
            "a b@example.com",
            ".a@example.com",
            "a..b@example.com",
            "a@-x.com",
            "a@x-.com",
            "a@example.123",
            "a@[127.0.0.1]",
            "a@exa mple.com",
            "\"a\"@example.com",
            "a@example.com\r\nBcc: x@y.com",
        ] {
            assert!(!correo_valido(c), "{c}");
        }
        assert!(!correo_valido(&format!("{}@example.com", "a".repeat(65))));
        assert!(dominio_valido("fe-dev.invalid"));
        assert!(!dominio_valido("localhost"));
    }

    /// Pares NIT/DV tomados de los XML de ejemplo de la Caja de herramientas
    /// (se omiten dos que traen DV incorrecto: 800197268-9 y 900508918-9).
    #[test]
    fn dv_vectores_de_los_ejemplos() {
        for (nit, dv) in [
            ("900374637", 0),
            ("981223983", 1),
            ("800242106", 2),
            ("900374636", 3),
            ("900108281", 3),
            ("800197268", 4),
            ("989123123", 4),
            ("995201603", 4),
            ("900373981", 5),
            ("99998888", 6),
            ("900508908", 9),
            ("900374634", 9),
            // NIT públicos de entidades colombianas (verificables en el RUT).
            ("890903938", 8),
            ("899999068", 1),
            ("610", 3),
            ("1832", 6),
        ] {
            assert_eq!(calcular_dv(nit), Some(dv), "{nit}");
        }
    }

    #[test]
    fn dv_entradas_invalidas() {
        assert_eq!(calcular_dv(""), None);
        assert_eq!(calcular_dv("12a"), None);
        assert_eq!(calcular_dv("1234567890123456"), None);
        assert!(calcular_dv("123456789012345").is_some());
    }

    #[test]
    fn nit_con_dv() {
        use TipoDocumentoIdentidad as T;
        assert!(Identificacion::nueva(T::Nit, "800197268", Some(4)).is_ok());
        assert_eq!(
            Identificacion::nueva(T::Nit, "800197268", Some(9)),
            Err(ErrorDominio::DvIncorrecto { esperado: 4 })
        );
        assert_eq!(
            Identificacion::nueva(T::Nit, "800197268", None),
            Err(ErrorDominio::DvFaltante)
        );
        assert!(Identificacion::nueva(T::Nit, "80019726-8", Some(4)).is_err());
        assert!(Identificacion::nueva(T::CedulaCiudadania, "1020304050", None).is_ok());
        assert!(Identificacion::nueva(T::CedulaCiudadania, "1020304050", Some(1)).is_err());
        assert!(Identificacion::nueva(T::CedulaCiudadania, "10A", None).is_err());
        assert!(Identificacion::nueva(T::Pasaporte, "AB-123456", None).is_ok());
        assert!(Identificacion::nueva(T::Pasaporte, "", None).is_err());
        assert!(Identificacion::nueva(T::Pasaporte, "AB 1", None).is_err());
    }

    #[test]
    fn identificacion_serde_valida() {
        let ok = r#"{"tipo":"31","numero":"800197268","dv":4}"#;
        let id: Identificacion = serde_json::from_str(ok).unwrap();
        assert_eq!(id.dv(), Some(4));
        assert_eq!(serde_json::to_string(&id).unwrap(), ok);
        assert!(
            serde_json::from_str::<Identificacion>(r#"{"tipo":"31","numero":"800197268","dv":3}"#)
                .is_err()
        );
    }

    #[test]
    fn debug_sin_datos_personales() {
        let id = Identificacion::nueva(TipoDocumentoIdentidad::Nit, "800197268", Some(4)).unwrap();
        let t = Tercero {
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
            identificacion: id,
            razon_social: "Empresa Secreta SAS".into(),
            regimen: RegimenTributario::Iva,
            responsabilidades: vec![ResponsabilidadFiscal::GranContribuyente],
            direccion: Some(Direccion {
                pais: Pais::CO,
                departamento: Departamento::try_from("11").ok(),
                municipio: Municipio::try_from("11001").ok(),
                linea: "Calle Falsa 123".into(),
                codigo_postal: None,
            }),
            correo: Some("persona@example.com".into()),
        };
        let s = format!("{t:?}");
        for dato in ["800197268", "Empresa Secreta", "Calle Falsa", "example.com"] {
            assert!(!s.contains(dato), "{dato} aparece en {s}");
        }
        assert!(t.validar_como_emisor().is_ok());
    }

    #[test]
    fn direccion_coherente() {
        let base = Direccion {
            pais: Pais::CO,
            departamento: Departamento::try_from("05").ok(),
            municipio: Municipio::try_from("05001").ok(),
            linea: "Cra 1".into(),
            codigo_postal: None,
        };
        assert!(base.validar().is_ok());
        let mut mala = base.clone();
        mala.municipio = Municipio::try_from("11001").ok();
        assert!(matches!(
            mala.validar(),
            Err(ErrorDominio::MunicipioFueraDeDepartamento { .. })
        ));
        let mut sin = base.clone();
        sin.municipio = None;
        assert!(matches!(
            sin.validar(),
            Err(ErrorDominio::DireccionIncoherente { .. })
        ));
        let extranjera = Direccion {
            pais: Pais::try_from("US").unwrap(),
            departamento: None,
            municipio: None,
            linea: "Main St".into(),
            codigo_postal: None,
        };
        assert!(extranjera.validar().is_ok());
    }
}
