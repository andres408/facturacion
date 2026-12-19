//! Factura, nota crédito y nota débito.

use serde::{Deserialize, Serialize};
use time::Date;

use crate::calculo::{Documento, calcular};
use crate::catalogos::{
    ConceptoNotaCredito, ConceptoNotaDebito, Moneda, TipoFactura, TipoOperacionFactura,
    TipoOperacionNotaCredito, TipoOperacionNotaDebito,
};
use crate::documento::{Cuerpo, MedioPago};
use crate::error::ErrorDominio;
use crate::fecha::FechaHora;
use crate::tercero::Tercero;

/// CUFE (SHA-384 en hexadecimal: 96 caracteres), normalizado a minúsculas.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cufe(String);

impl Cufe {
    /// Longitud en caracteres hexadecimales.
    pub const LONGITUD: usize = 96;

    /// El CUFE en minúsculas.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// CUFE/CUDE a partir de los 48 bytes de un SHA-384 (hexadecimal en
    /// minúsculas). No puede fallar: 48 bytes siempre dan 96 dígitos.
    #[must_use]
    pub fn desde_sha384(digest: &[u8; 48]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(Self::LONGITUD);
        for b in digest {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Self(s)
    }
}

impl TryFrom<&str> for Cufe {
    type Error = ErrorDominio;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if s.len() == Self::LONGITUD && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(s.to_ascii_lowercase()))
        } else {
            Err(ErrorDominio::CufeInvalido)
        }
    }
}

impl TryFrom<String> for Cufe {
    type Error = ErrorDominio;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::try_from(s.as_str())
    }
}

impl From<Cufe> for String {
    fn from(c: Cufe) -> Self {
        c.0
    }
}

/// Referencia de una nota a la factura que corrige (`cac:BillingReference`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenciaFactura {
    /// Número de la factura (prefijo + consecutivo).
    pub numero: String,
    /// CUFE de la factura (CUDE si es de contingencia tipo 03).
    pub cufe: Cufe,
    /// Fecha de emisión de la factura.
    pub fecha: Date,
    /// Tipo de la factura referenciada. Decide el algoritmo de
    /// `BillingReference/cbc:UUID/@schemeName`: `CUDE-SHA384` para la de
    /// contingencia tipo 03 y `CUFE-SHA384` para las demás (§11.4.1 nota 2,
    /// pág. 663; CBG05 / DBG05, págs. 119 y 469). Si falta en JSON: `01`.
    #[serde(default = "tipo_venta")]
    pub tipo: TipoFactura,
}

const fn tipo_venta() -> TipoFactura {
    TipoFactura::Venta
}

/// Datos comunes de encabezado.
///
/// `Debug` oculta `notas` (texto libre que puede traer datos personales);
/// los terceros ya ocultan los suyos.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encabezado {
    /// `cbc:ID`: prefijo + consecutivo.
    pub numero: String,
    /// `cbc:IssueDate` + `cbc:IssueTime`, en -05:00.
    pub emision: FechaHora,
    /// `cbc:DocumentCurrencyCode`.
    pub moneda: Moneda,
    /// Facturador electrónico.
    pub emisor: Tercero,
    /// Adquirente.
    pub adquirente: Tercero,
    /// Medios de pago (al menos uno).
    pub medios_pago: Vec<MedioPago>,
    /// `cbc:Note`.
    #[serde(default)]
    pub notas: Vec<String>,
}

impl std::fmt::Debug for Encabezado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encabezado")
            .field("numero", &self.numero)
            .field("emision", &self.emision)
            .field("moneda", &self.moneda)
            .field("emisor", &self.emisor)
            .field("adquirente", &self.adquirente)
            .field("medios_pago", &self.medios_pago)
            .field("notas", &format_args!("[{} REDACTADAS]", self.notas.len()))
            .finish()
    }
}

impl Encabezado {
    fn validar(&self) -> Result<(), ErrorDominio> {
        if self.numero.trim().is_empty() {
            return Err(ErrorDominio::Vacio { campo: "ID" });
        }
        self.emisor.validar_como_emisor()?;
        self.adquirente.validar()?;
        if self.medios_pago.is_empty() {
            return Err(ErrorDominio::Vacio {
                campo: "PaymentMeans",
            });
        }
        for m in &self.medios_pago {
            m.validar()?;
        }
        Ok(())
    }
}

/// Factura electrónica de venta.
///
/// Al deserializar se valida el encabezado y se recalcula con
/// [`Factura::nueva`] (ver [`Documento`] para los totales recibidos).
///
/// Campos privados y sin métodos `&mut`: una factura válida no se puede
/// alterar, solo leer:
///
/// ```
/// # fn f(factura: &fe_domain::Factura) -> rust_decimal::Decimal {
/// let _ = factura.encabezado().emisor.direccion.as_ref();
/// let _ = (fe_domain::catalogos::TipoFactura::Venta, fe_domain::catalogos::TipoOperacionFactura::Estandar);
/// factura.documento().totales().total_a_pagar()
/// # }
/// ```
///
/// Estos usos no compilan desde fuera del crate:
///
/// ```compile_fail
/// # fn f(mut factura: fe_domain::Factura) {
/// factura.documento.totales.total_a_pagar = rust_decimal::Decimal::ZERO;
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(mut factura: fe_domain::Factura) {
/// factura.encabezado.emisor.direccion = None;
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(mut factura: fe_domain::Factura, e: fe_domain::Encabezado) {
/// *factura.encabezado() = e;
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(d: fe_domain::Documento, e: fe_domain::Encabezado) {
/// let _ = fe_domain::Factura {
///     encabezado: e,
///     tipo: fe_domain::catalogos::TipoFactura::Venta,
///     operacion: fe_domain::catalogos::TipoOperacionFactura::Estandar,
///     vencimiento: None,
///     documento: d,
/// };
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FacturaSinValidar")]
pub struct Factura {
    encabezado: Encabezado,
    tipo: TipoFactura,
    operacion: TipoOperacionFactura,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vencimiento: Option<Date>,
    documento: Documento,
}

impl Factura {
    /// Encabezado.
    #[must_use]
    pub fn encabezado(&self) -> &Encabezado {
        &self.encabezado
    }

    /// `cbc:InvoiceTypeCode`.
    #[must_use]
    pub fn tipo(&self) -> TipoFactura {
        self.tipo
    }

    /// `cbc:CustomizationID`.
    #[must_use]
    pub fn operacion(&self) -> TipoOperacionFactura {
        self.operacion
    }

    /// `cbc:DueDate`.
    #[must_use]
    pub fn vencimiento(&self) -> Option<Date> {
        self.vencimiento
    }

    /// Cuerpo y totales calculados.
    #[must_use]
    pub fn documento(&self) -> &Documento {
        &self.documento
    }
}

/// Forma serializada de [`Factura`] antes de validar.
#[derive(Deserialize)]
struct FacturaSinValidar {
    encabezado: Encabezado,
    tipo: TipoFactura,
    operacion: TipoOperacionFactura,
    #[serde(default)]
    vencimiento: Option<Date>,
    documento: Documento,
}

impl TryFrom<FacturaSinValidar> for Factura {
    type Error = ErrorDominio;
    fn try_from(v: FacturaSinValidar) -> Result<Self, Self::Error> {
        Self::nueva(
            v.encabezado,
            v.tipo,
            v.operacion,
            v.vencimiento,
            v.documento.into_cuerpo(),
        )
    }
}

impl Factura {
    /// Valida y calcula una factura.
    ///
    /// # Errors
    /// Cualquier [`ErrorDominio`].
    pub fn nueva(
        encabezado: Encabezado,
        tipo: TipoFactura,
        operacion: TipoOperacionFactura,
        vencimiento: Option<Date>,
        cuerpo: Cuerpo,
    ) -> Result<Self, ErrorDominio> {
        encabezado.validar()?;
        Ok(Self {
            encabezado,
            tipo,
            operacion,
            vencimiento,
            documento: calcular(cuerpo)?,
        })
    }
}

/// Exige referencia con `con_ref` y la prohíbe en otro caso.
fn validar_referencia(
    con_ref: bool,
    codigo: &'static str,
    referencia: Option<&ReferenciaFactura>,
) -> Result<(), ErrorDominio> {
    match (con_ref, referencia) {
        (true, None) => Err(ErrorDominio::ReferenciaFaltante {
            customization: codigo,
        }),
        (false, Some(_)) => Err(ErrorDominio::ReferenciaInesperada {
            customization: codigo,
        }),
        _ => Ok(()),
    }
}

/// Nota crédito.
///
/// Al deserializar se valida el encabezado y se recalcula con
/// [`NotaCredito::nueva`] (ver [`Documento`] para los totales recibidos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "NotaCreditoSinValidar")]
pub struct NotaCredito {
    encabezado: Encabezado,
    operacion: TipoOperacionNotaCredito,
    concepto: ConceptoNotaCredito,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    referencia: Option<ReferenciaFactura>,
    documento: Documento,
}

impl NotaCredito {
    /// Encabezado.
    #[must_use]
    pub fn encabezado(&self) -> &Encabezado {
        &self.encabezado
    }

    /// `cbc:CustomizationID` (20 con referencia, 22 sin referencia).
    #[must_use]
    pub fn operacion(&self) -> TipoOperacionNotaCredito {
        self.operacion
    }

    /// `cac:DiscrepancyResponse/cbc:ResponseCode`.
    #[must_use]
    pub fn concepto(&self) -> ConceptoNotaCredito {
        self.concepto
    }

    /// Factura corregida; presente con 20, ausente con 22.
    #[must_use]
    pub fn referencia(&self) -> Option<&ReferenciaFactura> {
        self.referencia.as_ref()
    }

    /// Cuerpo y totales calculados (`LegalMonetaryTotal`).
    #[must_use]
    pub fn documento(&self) -> &Documento {
        &self.documento
    }
}

/// Forma serializada de [`NotaCredito`] antes de validar.
#[derive(Deserialize)]
struct NotaCreditoSinValidar {
    encabezado: Encabezado,
    operacion: TipoOperacionNotaCredito,
    concepto: ConceptoNotaCredito,
    #[serde(default)]
    referencia: Option<ReferenciaFactura>,
    documento: Documento,
}

impl TryFrom<NotaCreditoSinValidar> for NotaCredito {
    type Error = ErrorDominio;
    fn try_from(v: NotaCreditoSinValidar) -> Result<Self, Self::Error> {
        Self::nueva(
            v.encabezado,
            v.operacion,
            v.concepto,
            v.referencia,
            v.documento.into_cuerpo(),
        )
    }
}

impl NotaCredito {
    /// Valida y calcula una nota crédito.
    ///
    /// # Errors
    /// Cualquier [`ErrorDominio`]; en particular
    /// [`ErrorDominio::ReferenciaFaltante`] / [`ErrorDominio::ReferenciaInesperada`].
    pub fn nueva(
        encabezado: Encabezado,
        operacion: TipoOperacionNotaCredito,
        concepto: ConceptoNotaCredito,
        referencia: Option<ReferenciaFactura>,
        cuerpo: Cuerpo,
    ) -> Result<Self, ErrorDominio> {
        validar_referencia(
            operacion == TipoOperacionNotaCredito::ConReferencia,
            operacion.as_code(),
            referencia.as_ref(),
        )?;
        encabezado.validar()?;
        Ok(Self {
            encabezado,
            operacion,
            concepto,
            referencia,
            documento: calcular(cuerpo)?,
        })
    }
}

/// Nota débito. Sus totales se emiten en `RequestedMonetaryTotal`.
///
/// Al deserializar se valida el encabezado y se recalcula con
/// [`NotaDebito::nueva`] (ver [`Documento`] para los totales recibidos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "NotaDebitoSinValidar")]
pub struct NotaDebito {
    encabezado: Encabezado,
    operacion: TipoOperacionNotaDebito,
    concepto: ConceptoNotaDebito,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    referencia: Option<ReferenciaFactura>,
    documento: Documento,
}

impl NotaDebito {
    /// Encabezado.
    #[must_use]
    pub fn encabezado(&self) -> &Encabezado {
        &self.encabezado
    }

    /// `cbc:CustomizationID` (30 con referencia, 32 sin referencia).
    #[must_use]
    pub fn operacion(&self) -> TipoOperacionNotaDebito {
        self.operacion
    }

    /// `cac:DiscrepancyResponse/cbc:ResponseCode`.
    #[must_use]
    pub fn concepto(&self) -> ConceptoNotaDebito {
        self.concepto
    }

    /// Factura corregida; presente con 30, ausente con 32.
    #[must_use]
    pub fn referencia(&self) -> Option<&ReferenciaFactura> {
        self.referencia.as_ref()
    }

    /// Cuerpo y totales calculados (`RequestedMonetaryTotal`).
    #[must_use]
    pub fn documento(&self) -> &Documento {
        &self.documento
    }
}

/// Forma serializada de [`NotaDebito`] antes de validar.
#[derive(Deserialize)]
struct NotaDebitoSinValidar {
    encabezado: Encabezado,
    operacion: TipoOperacionNotaDebito,
    concepto: ConceptoNotaDebito,
    #[serde(default)]
    referencia: Option<ReferenciaFactura>,
    documento: Documento,
}

impl TryFrom<NotaDebitoSinValidar> for NotaDebito {
    type Error = ErrorDominio;
    fn try_from(v: NotaDebitoSinValidar) -> Result<Self, Self::Error> {
        Self::nueva(
            v.encabezado,
            v.operacion,
            v.concepto,
            v.referencia,
            v.documento.into_cuerpo(),
        )
    }
}

impl NotaDebito {
    /// Valida y calcula una nota débito.
    ///
    /// # Errors
    /// Cualquier [`ErrorDominio`]; en particular
    /// [`ErrorDominio::ReferenciaFaltante`] / [`ErrorDominio::ReferenciaInesperada`].
    pub fn nueva(
        encabezado: Encabezado,
        operacion: TipoOperacionNotaDebito,
        concepto: ConceptoNotaDebito,
        referencia: Option<ReferenciaFactura>,
        cuerpo: Cuerpo,
    ) -> Result<Self, ErrorDominio> {
        validar_referencia(
            operacion == TipoOperacionNotaDebito::ConReferencia,
            operacion.as_code(),
            referencia.as_ref(),
        )?;
        encabezado.validar()?;
        Ok(Self {
            encabezado,
            operacion,
            concepto,
            referencia,
            documento: calcular(cuerpo)?,
        })
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::catalogos::*;
    use crate::documento::{Impuesto, Linea, Tarifa};
    use crate::tercero::{Direccion, Identificacion};
    use rust_decimal::Decimal;
    use time::macros::{date, datetime};

    /// CUFE de la factura referenciada en `CreditNote.xml` de la Caja de herramientas.
    const CUFE_EJEMPLO: &str = "e988c01fe2901d1bbf37911758961f7083b6e5c58400552b309549d6fbaa6402c8ff67b51d3c6f4ed478dc94b0c8b0fc";

    fn tercero(nit: &str, dv: u8) -> Tercero {
        Tercero {
            tipo_organizacion: TipoOrganizacion::PersonaJuridica,
            identificacion: Identificacion::nueva(TipoDocumentoIdentidad::Nit, nit, Some(dv))
                .unwrap(),
            razon_social: "Razón social de prueba".into(),
            regimen: RegimenTributario::Iva,
            responsabilidades: vec![ResponsabilidadFiscal::NoAplica],
            direccion: Some(Direccion {
                pais: Pais::CO,
                departamento: Departamento::try_from("11").ok(),
                municipio: Municipio::try_from("11001").ok(),
                linea: "Dirección de prueba".into(),
                codigo_postal: None,
            }),
            correo: None,
        }
    }

    fn encabezado() -> Encabezado {
        Encabezado {
            numero: "SETP990000001".into(),
            emision: FechaHora::nueva(datetime!(2026-12-18 10:00 -5)).unwrap(),
            moneda: Moneda::COP,
            emisor: tercero("800197268", 4),
            adquirente: tercero("900108281", 3),
            medios_pago: vec![MedioPago {
                forma: FormaPago::Contado,
                medio: CodigoMedioPago::try_from("10").unwrap(),
                vencimiento: None,
            }],
            notas: vec![],
        }
    }

    fn cuerpo() -> Cuerpo {
        Cuerpo {
            lineas: vec![Linea {
                descripcion: "Producto".into(),
                cantidad: Decimal::ONE,
                unidad: UnidadMedida::UNIDAD,
                precio_unitario: Decimal::from(1_500_000),
                descuentos_cargos: vec![],
                impuestos: vec![Impuesto {
                    tributo: Tributo::Iva,
                    tarifa: Tarifa::Porcentaje(Decimal::from(19)),
                    base_gravable: None,
                }],
                muestra_gratis: None,
            }],
            ..Cuerpo::default()
        }
    }

    fn referencia() -> ReferenciaFactura {
        ReferenciaFactura {
            numero: "SETP990000015".into(),
            cufe: Cufe::try_from(CUFE_EJEMPLO).unwrap(),
            fecha: date!(2019 - 06 - 21),
            tipo: TipoFactura::Venta,
        }
    }

    #[test]
    fn referencia_tipo_por_defecto_y_contingencia() {
        let json =
            format!(r#"{{"numero":"SETP990000015","cufe":"{CUFE_EJEMPLO}","fecha":"2019-06-21"}}"#);
        let r: ReferenciaFactura = serde_json::from_str(&json).unwrap();
        assert_eq!(r, referencia());
        let r03 = ReferenciaFactura {
            tipo: TipoFactura::Talonario,
            ..referencia()
        };
        let ida = serde_json::to_string(&r03).unwrap();
        assert!(ida.contains(r#""tipo":"03""#), "{ida}");
        assert_eq!(
            serde_json::from_str::<ReferenciaFactura>(&ida).unwrap(),
            r03
        );
    }

    #[test]
    fn cufe_desde_sha384() {
        let mut d = [0u8; 48];
        d[0] = 0xab;
        d[47] = 0x0f;
        let c = Cufe::desde_sha384(&d);
        assert_eq!(c.as_str().len(), Cufe::LONGITUD);
        assert!(c.as_str().starts_with("ab00"));
        assert!(c.as_str().ends_with("000f"));
        assert_eq!(Cufe::try_from(c.as_str()), Ok(c.clone()));
    }

    #[test]
    fn cufe_formato() {
        assert!(Cufe::try_from(CUFE_EJEMPLO).is_ok());
        let mayus = CUFE_EJEMPLO.to_ascii_uppercase();
        assert_eq!(
            Cufe::try_from(mayus.as_str()).unwrap().as_str(),
            CUFE_EJEMPLO
        );
        assert_eq!(
            Cufe::try_from(&CUFE_EJEMPLO[1..]),
            Err(ErrorDominio::CufeInvalido)
        );
        let malo = format!("{}g", &CUFE_EJEMPLO[1..]);
        assert_eq!(
            Cufe::try_from(malo.as_str()),
            Err(ErrorDominio::CufeInvalido)
        );
    }

    #[test]
    fn factura_vector_cufe_del_anexo() {
        // §11.2 (PDF pág. 657): ValFac 1500000.00, ValImp1 285000.00, ValTot 1785000.00.
        let f = Factura::nueva(
            encabezado(),
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            None,
            cuerpo(),
        )
        .unwrap();
        let t = f.documento().totales();
        assert_eq!(crate::formato_cufe(t.valor_bruto()), "1500000.00");
        assert_eq!(crate::formato_cufe(t.impuestos()[0].valor()), "285000.00");
        assert_eq!(crate::formato_cufe(t.total_a_pagar()), "1785000.00");
    }

    #[test]
    fn nota_credito_referencia() {
        use TipoOperacionNotaCredito as Op;
        let c = ConceptoNotaCredito::DevolucionParcial;
        assert!(
            NotaCredito::nueva(
                encabezado(),
                Op::ConReferencia,
                c,
                Some(referencia()),
                cuerpo()
            )
            .is_ok()
        );
        assert_eq!(
            NotaCredito::nueva(encabezado(), Op::ConReferencia, c, None, cuerpo()),
            Err(ErrorDominio::ReferenciaFaltante {
                customization: "20"
            })
        );
        assert!(NotaCredito::nueva(encabezado(), Op::SinReferencia, c, None, cuerpo()).is_ok());
        assert_eq!(
            NotaCredito::nueva(
                encabezado(),
                Op::SinReferencia,
                c,
                Some(referencia()),
                cuerpo()
            ),
            Err(ErrorDominio::ReferenciaInesperada {
                customization: "22"
            })
        );
    }

    #[test]
    fn nota_debito_referencia() {
        use TipoOperacionNotaDebito as Op;
        let c = ConceptoNotaDebito::Intereses;
        assert!(
            NotaDebito::nueva(
                encabezado(),
                Op::ConReferencia,
                c,
                Some(referencia()),
                cuerpo()
            )
            .is_ok()
        );
        assert_eq!(
            NotaDebito::nueva(encabezado(), Op::ConReferencia, c, None, cuerpo()),
            Err(ErrorDominio::ReferenciaFaltante {
                customization: "30"
            })
        );
        assert!(NotaDebito::nueva(encabezado(), Op::SinReferencia, c, None, cuerpo()).is_ok());
        assert_eq!(
            NotaDebito::nueva(
                encabezado(),
                Op::SinReferencia,
                c,
                Some(referencia()),
                cuerpo()
            ),
            Err(ErrorDominio::ReferenciaInesperada {
                customization: "32"
            })
        );
    }

    #[test]
    fn factura_serde_ida_y_vuelta_con_montos_en_texto() {
        let f = Factura::nueva(
            encabezado(),
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            None,
            cuerpo(),
        )
        .unwrap();
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""total_a_pagar":"1785000.00""#), "{json}");
        assert!(json.contains(r#""emision":"2026-12-18T10:00:00-05:00""#));
        let g: Factura = serde_json::from_str(&json).unwrap();
        assert_eq!(f, g);
    }

    #[test]
    fn factura_deserializada_se_valida_y_recalcula() {
        let f = Factura::nueva(
            encabezado(),
            TipoFactura::Venta,
            TipoOperacionFactura::Estandar,
            None,
            cuerpo(),
        )
        .unwrap();
        let mut v = serde_json::to_value(&f).unwrap();
        v["documento"]["totales"]["total_a_pagar"] = "1.00".into();
        let e = serde_json::from_value::<Factura>(v).unwrap_err();
        assert!(e.to_string().contains("no coinciden"), "{e}");

        let mut v = serde_json::to_value(&f).unwrap();
        v["encabezado"]["medios_pago"] = serde_json::json!([]);
        assert!(serde_json::from_value::<Factura>(v).is_err());

        let n = NotaCredito::nueva(
            encabezado(),
            TipoOperacionNotaCredito::ConReferencia,
            ConceptoNotaCredito::Anulacion,
            Some(referencia()),
            cuerpo(),
        )
        .unwrap();
        let mut v = serde_json::to_value(&n).unwrap();
        assert!(serde_json::from_value::<NotaCredito>(v.clone()).is_ok());
        v.as_object_mut().unwrap().remove("referencia");
        assert!(
            serde_json::from_value::<NotaCredito>(v).is_err(),
            "20 sin referencia"
        );

        let nd = NotaDebito::nueva(
            encabezado(),
            TipoOperacionNotaDebito::SinReferencia,
            ConceptoNotaDebito::Otros,
            None,
            cuerpo(),
        )
        .unwrap();
        let mut v = serde_json::to_value(&nd).unwrap();
        v["documento"]["totales"]["valor_bruto"] = "0.00".into();
        assert!(serde_json::from_value::<NotaDebito>(v).is_err());
    }

    #[test]
    fn encabezado_debug_oculta_notas() {
        let mut e = encabezado();
        e.notas.push("Cliente Juan Pérez, cédula 1020304050".into());
        let s = format!("{e:?}");
        assert!(!s.contains("Juan") && !s.contains("1020304050"), "{s}");
        assert!(s.contains("[1 REDACTADAS]"));
    }

    #[test]
    fn decimal_no_acepta_numeros_json() {
        assert!(serde_json::from_str::<Decimal>("\"1.10\"").is_ok());
        assert!(
            serde_json::from_str::<Decimal>("1.10").is_err(),
            "nunca desde flotante"
        );
    }

    #[test]
    fn encabezado_validado() {
        let mut e = encabezado();
        e.emisor.direccion = None;
        assert!(
            Factura::nueva(
                e,
                TipoFactura::Venta,
                TipoOperacionFactura::Estandar,
                None,
                cuerpo()
            )
            .is_err()
        );
        let mut e = encabezado();
        e.medios_pago.clear();
        assert_eq!(
            Factura::nueva(
                e,
                TipoFactura::Venta,
                TipoOperacionFactura::Estandar,
                None,
                cuerpo()
            ),
            Err(ErrorDominio::Vacio {
                campo: "PaymentMeans"
            })
        );
    }
}
