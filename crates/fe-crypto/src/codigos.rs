//! CUFE, CUDE y `SoftwareSecurityCode`.

use fe_domain::{Cufe, FechaHora, formato_cufe};
use rust_decimal::Decimal;
use sha2::{Digest, Sha384};
use time::Date;

use crate::error::ErrorCrypto;
use crate::secreto::{ClaveTecnica, PinSoftware};

/// Ambiente de destino (`cbc:ProfileExecutionID`, `cbc:UUID/@schemeID` y
/// `TipoAmbiente` del CUFE; §13.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ambiente {
    /// `1`: producción.
    Produccion,
    /// `2`: pruebas (habilitación).
    Pruebas,
}

impl Ambiente {
    /// Código DIAN (`"1"` o `"2"`).
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Produccion => "1",
            Self::Pruebas => "2",
        }
    }

    /// Ambiente a partir de su código.
    #[must_use]
    pub fn desde_codigo(codigo: &str) -> Option<Self> {
        match codigo {
            "1" => Some(Self::Produccion),
            "2" => Some(Self::Pruebas),
            _ => None,
        }
    }

    /// URL de consulta del documento para `sts:QRCode` (§11.7.1, pág. 677):
    /// `https://catalogo-vpfe[-hab].dian.gov.co/document/searchqr?documentkey=`.
    #[must_use]
    pub const fn url_qr(self) -> &'static str {
        match self {
            Self::Produccion => "https://catalogo-vpfe.dian.gov.co/document/searchqr?documentkey=",
            Self::Pruebas => "https://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey=",
        }
    }
}

/// `FecFac` / `cbc:IssueDate` y demás fechas UBL: `AAAA-MM-DD`.
///
/// Es la única conversión de fechas a texto: la usan el CUFE y el XML, de
/// modo que no pueden divergir.
#[must_use]
pub fn texto_fecha(fecha: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        fecha.year(),
        u8::from(fecha.month()),
        fecha.day()
    )
}

/// `HorFac` / `cbc:IssueTime`: `HH:MM:SS-05:00` (con zona, sin fracciones).
#[must_use]
pub fn texto_hora(emision: FechaHora) -> String {
    let hora = emision.hora();
    let offset = emision.valor().offset();
    let (oh, om, _) = offset.as_hms();
    let signo = if offset.is_negative() { '-' } else { '+' };
    format!(
        "{:02}:{:02}:{:02}{signo}{:02}:{:02}",
        hora.hour(),
        hora.minute(),
        hora.second(),
        oh.unsigned_abs(),
        om.unsigned_abs()
    )
}

/// Datos públicos de la cadena del CUFE/CUDE (todo menos el secreto).
///
/// Los montos se convierten con [`formato_cufe`] (2 decimales truncados).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatosCufe<'a> {
    /// `NumFac`: `cbc:ID` (prefijo + consecutivo).
    pub numero: &'a str,
    /// `FecFac` + `HorFac`: `cbc:IssueDate` y `cbc:IssueTime`.
    pub emision: FechaHora,
    /// `ValFac`: `LegalMonetaryTotal/LineExtensionAmount` (en la nota débito,
    /// `RequestedMonetaryTotal`).
    pub valor_bruto: Decimal,
    /// `ValImp1`: `TaxTotal/TaxAmount` del IVA (`01`); 0 si no hay.
    pub iva: Decimal,
    /// `ValImp2`: `TaxTotal/TaxAmount` del INC (`04`); 0 si no hay.
    pub inc: Decimal,
    /// `ValImp3`: `TaxTotal/TaxAmount` del ICA (`03`); 0 si no hay.
    pub ica: Decimal,
    /// `ValTot`: `PayableAmount`.
    pub total: Decimal,
    /// `NitOFE`: NIT del emisor sin DV.
    pub nit_emisor: &'a str,
    /// `NumAdq`: identificación del adquirente sin DV.
    pub num_adquirente: &'a str,
    /// `TipoAmbiente`.
    pub ambiente: Ambiente,
}

/// Códigos fijos de los tributos en la cadena (§11.2).
const COD_IVA: &str = "01";
const COD_INC: &str = "04";
const COD_ICA: &str = "03";

/// Texto de un campo de identificación: no vacío, sin espacios ni control.
fn campo(valor: &str, nombre: &'static str) -> Result<(), ErrorCrypto> {
    if valor.is_empty() || valor.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ErrorCrypto::CampoInvalido { campo: nombre });
    }
    Ok(())
}

impl DatosCufe<'_> {
    fn validar(&self) -> Result<(), ErrorCrypto> {
        campo(self.numero, "NumFac")?;
        campo(self.nit_emisor, "NitOFE")?;
        campo(self.num_adquirente, "NumAdq")
    }

    /// Recorre la cadena hasta `NumAdq` (sin el secreto ni el ambiente).
    fn partes(&self, mut f: impl FnMut(&[u8])) {
        let fec = texto_fecha(self.emision.fecha());
        let hor = texto_hora(self.emision);
        f(self.numero.as_bytes());
        f(fec.as_bytes());
        f(hor.as_bytes());
        f(formato_cufe(self.valor_bruto).as_bytes());
        f(COD_IVA.as_bytes());
        f(formato_cufe(self.iva).as_bytes());
        f(COD_INC.as_bytes());
        f(formato_cufe(self.inc).as_bytes());
        f(COD_ICA.as_bytes());
        f(formato_cufe(self.ica).as_bytes());
        f(formato_cufe(self.total).as_bytes());
        f(self.nit_emisor.as_bytes());
        f(self.num_adquirente.as_bytes());
    }

    /// Cadena **sin el secreto ni el ambiente** (de `NumFac` a `NumAdq`).
    /// Sirve para diagnóstico y para comparar con los ejemplos del anexo; la
    /// cadena completa nunca se arma en memoria.
    #[must_use]
    pub fn cadena_publica(&self) -> String {
        let mut s = String::with_capacity(160);
        self.partes(|b| s.push_str(&String::from_utf8_lossy(b)));
        s
    }

    fn hash(&self, secreto: &[u8]) -> Result<Cufe, ErrorCrypto> {
        self.validar()?;
        let mut h = Sha384::new();
        self.partes(|b| h.update(b));
        h.update(secreto);
        h.update(self.ambiente.as_code().as_bytes());
        Ok(Cufe::desde_sha384(&h.finalize().into()))
    }
}

/// CUFE de una factura electrónica de venta (§11.2, pág. 655-658).
///
/// # Errors
/// [`ErrorCrypto::CampoInvalido`] si `NumFac`, `NitOFE` o `NumAdq` están
/// vacíos o traen espacios.
pub fn cufe(datos: &DatosCufe<'_>, clave: &ClaveTecnica) -> Result<Cufe, ErrorCrypto> {
    datos.hash(clave.bytes())
}

/// CUDE de una nota crédito, nota débito o factura de contingencia tipo 03
/// (§11.4, pág. 660-670): la misma cadena del CUFE con el PIN del software
/// en lugar de la clave técnica.
///
/// # Errors
/// Como [`cufe`].
pub fn cude(datos: &DatosCufe<'_>, pin: &PinSoftware) -> Result<Cufe, ErrorCrypto> {
    datos.hash(pin.bytes())
}

/// `sts:SoftwareSecurityCode` = `SHA-384(SoftwareID + PIN + NúmeroDocumento)`
/// en hexadecimal minúsculo (§11.8, pág. 677-678). `numero` es el `cbc:ID`
/// del documento.
///
/// # Errors
/// [`ErrorCrypto::CampoInvalido`] si `software_id` o `numero` están vacíos o
/// traen espacios.
pub fn software_security_code(
    software_id: &str,
    pin: &PinSoftware,
    numero: &str,
) -> Result<String, ErrorCrypto> {
    campo(software_id, "SoftwareID")?;
    campo(numero, "NroDocumento")?;
    let mut h = Sha384::new();
    h.update(software_id.as_bytes());
    h.update(pin.bytes());
    h.update(numero.as_bytes());
    Ok(String::from(Cufe::desde_sha384(&h.finalize().into())))
}

/// Datos públicos del CUDE de un evento `ApplicationResponse` (§11.5,
/// pág. 670-672): `Num_DE + Fec_Emi + Hor_Emi + NitFE + DocAdq +
/// ResponseCode + ID + DocumentTypeCode + Software-PIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatosCudeEvento<'a> {
    /// `Num_DE`: `cbc:ID` del evento.
    pub numero: &'a str,
    /// `Fec_Emi` + `Hor_Emi`: `cbc:IssueDate` y `cbc:IssueTime`.
    pub emision: FechaHora,
    /// `NitFE`: `SenderParty/PartyTaxScheme/CompanyID` (sin DV).
    pub nit_emisor: &'a str,
    /// `DocAdq`: `ReceiverParty/PartyTaxScheme/CompanyID` (sin DV).
    pub doc_receptor: &'a str,
    /// `ResponseCode` (`030` … `034`).
    pub codigo_respuesta: &'a str,
    /// `DocumentReference/cbc:ID` (número de la factura referenciada).
    pub id_referencia: &'a str,
    /// `DocumentReference/cbc:DocumentTypeCode` (`01`).
    pub tipo_referencia: &'a str,
}

impl DatosCudeEvento<'_> {
    fn partes(&self, mut f: impl FnMut(&[u8])) {
        let fec = texto_fecha(self.emision.fecha());
        let hor = texto_hora(self.emision);
        f(self.numero.as_bytes());
        f(fec.as_bytes());
        f(hor.as_bytes());
        f(self.nit_emisor.as_bytes());
        f(self.doc_receptor.as_bytes());
        f(self.codigo_respuesta.as_bytes());
        f(self.id_referencia.as_bytes());
        f(self.tipo_referencia.as_bytes());
    }

    /// Cadena **sin el PIN** (diagnóstico y comparación con el anexo).
    #[must_use]
    pub fn cadena_publica(&self) -> String {
        let mut s = String::with_capacity(96);
        self.partes(|b| s.push_str(&String::from_utf8_lossy(b)));
        s
    }
}

/// CUDE de un evento RADIAN (§11.5, pág. 670-672). La cadena con el PIN no
/// se arma en memoria: las partes van directo al hash.
///
/// # Errors
/// [`ErrorCrypto::CampoInvalido`] si algún campo está vacío o trae espacios.
pub fn cude_evento(datos: &DatosCudeEvento<'_>, pin: &PinSoftware) -> Result<Cufe, ErrorCrypto> {
    campo(datos.numero, "Num_DE")?;
    campo(datos.nit_emisor, "NitFE")?;
    campo(datos.doc_receptor, "DocAdq")?;
    campo(datos.codigo_respuesta, "ResponseCode")?;
    campo(datos.id_referencia, "ID")?;
    campo(datos.tipo_referencia, "DocumentTypeCode")?;
    let mut h = Sha384::new();
    datos.partes(|b| h.update(b));
    h.update(pin.bytes());
    Ok(Cufe::desde_sha384(&h.finalize().into()))
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::str::FromStr;
    use time::macros::datetime;

    fn d(s: &str) -> Decimal {
        Decimal::from_str(s).unwrap()
    }

    fn fecha(f: time::OffsetDateTime) -> FechaHora {
        FechaHora::nueva(f).unwrap()
    }

    // Las claves técnicas y PIN de estas pruebas son los valores PÚBLICOS de
    // ejemplo del anexo técnico 1.9 (§11.2 y §11.4). No son secretos reales.

    /// §11.5, pág. 671-672: CUDE de un evento (valores PÚBLICOS del anexo).
    #[test]
    fn vector_cude_evento_pag_671() {
        let datos = DatosCudeEvento {
            numero: "1",
            emision: fecha(datetime!(2019-04-30 19:48:50 -5)),
            nit_emisor: "99998888",
            doc_receptor: "800197268",
            codigo_respuesta: "030",
            id_referencia: "FE123",
            tipo_referencia: "01",
        };
        assert_eq!(
            datos.cadena_publica(),
            "12019-04-3019:48:50-05:0099998888800197268030FE12301"
        );
        let pin = PinSoftware::nuevo("11111".into()).unwrap();
        assert_eq!(
            cude_evento(&datos, &pin).unwrap().as_str(),
            "0d91ba25b01f5e7dbda870a11b274501d3a62a73e91932c473c86c93f12a142a2ac45876efcde3e679024a01c0be41f9"
        );
    }

    /// Ejemplo `030 - Acuse_ReciboFEV.xml` de la caja: su primera
    /// `cbc:Note` es la cadena del CUDE (con NIT distintos de los de las
    /// partes del mismo XML: errata del ejemplo) y el PIN público `20191`.
    #[test]
    fn vector_cude_evento_ejemplo_030() {
        let datos = DatosCudeEvento {
            numero: "ACR0021",
            emision: fecha(datetime!(2020-12-12 18:30:37 -5)),
            nit_emisor: "900373987",
            doc_receptor: "900373981",
            codigo_respuesta: "030",
            id_referencia: "SETG980000358",
            tipo_referencia: "01",
        };
        let pin = PinSoftware::nuevo("20191".into()).unwrap();
        assert_eq!(
            cude_evento(&datos, &pin).unwrap().as_str(),
            "38e5e41cb74e974e9b1e5b51a5fdaa767cfeb0df033e354d651b2738dd625957ac4c639450bcbb9f63e0ae944b4b33be"
        );
        assert_eq!(
            software_security_code("fa326ca7-c1f8-40d3-a6fc-24d7c1040607", &pin, "ACR0021")
                .unwrap(),
            "55dfb0384c1d47d41568fbf9b5a5b92151b13490ea4d6cfc45d6b6b4256b81cd1987b188daa53d5f7211fd758eaa4a14"
        );
        let mut otro = datos.clone();
        otro.codigo_respuesta = "032";
        assert!(cude_evento(&otro, &pin).is_ok_and(|c| !c.as_str().starts_with("38e5e41c")));
        otro.id_referencia = "";
        assert!(cude_evento(&otro, &pin).is_err());
    }

    /// §11.2.1, pág. 657: CUFE de una factura electrónica de venta.
    #[test]
    fn vector_cufe_pag_657() {
        let datos = DatosCufe {
            numero: "323200000129",
            emision: fecha(datetime!(2019-01-16 10:53:10 -5)),
            valor_bruto: d("1500000.00"),
            iva: d("285000.00"),
            inc: d("0.00"),
            ica: d("0.00"),
            total: d("1785000.00"),
            nit_emisor: "700085371",
            num_adquirente: "800199436",
            ambiente: Ambiente::Produccion,
        };
        assert_eq!(
            datos.cadena_publica(),
            "3232000001292019-01-1610:53:10-05:001500000.0001285000.00040.00030.001785000.00700085371800199436"
        );
        let clave = ClaveTecnica::nueva("693ff6f2a553c3646a063436fd4dd9ded0311471".into()).unwrap();
        assert_eq!(
            cufe(&datos, &clave).unwrap().as_str(),
            "8bb918b19ba22a694f1da11c643b5e9de39adf60311cf179179e9b33381030bcd4c3c3f156c506ed5908f9276f5bd9b4"
        );
    }

    /// Montos sin decimales en la entrada: `formato_cufe` completa a 2.
    #[test]
    fn vector_cufe_pag_657_montos_enteros() {
        let datos = DatosCufe {
            numero: "323200000129",
            emision: fecha(datetime!(2019-01-16 10:53:10 -5)),
            valor_bruto: d("1500000"),
            iva: d("285000"),
            inc: Decimal::ZERO,
            ica: Decimal::ZERO,
            total: d("1785000"),
            nit_emisor: "700085371",
            num_adquirente: "800199436",
            ambiente: Ambiente::Produccion,
        };
        let clave = ClaveTecnica::nueva("693ff6f2a553c3646a063436fd4dd9ded0311471".into()).unwrap();
        assert!(
            cufe(&datos, &clave)
                .unwrap()
                .as_str()
                .starts_with("8bb918b19ba2")
        );
    }

    /// §11.4.1, pág. 661-662: CUDE del documento electrónico de transmisión
    /// (factura tipo 03), con el PIN `12345`.
    #[test]
    fn vector_cude_tipo_03_pag_662() {
        let datos = DatosCufe {
            numero: "8110007871",
            emision: fecha(datetime!(2019-02-20 16:46:55 -5)),
            valor_bruto: d("235.28"),
            iva: d("19.00"),
            inc: d("0.00"),
            ica: d("8.28"),
            total: d("262.56"),
            nit_emisor: "900373076",
            num_adquirente: "8355990",
            ambiente: Ambiente::Pruebas,
        };
        assert_eq!(
            datos.cadena_publica(),
            "81100078712019-02-2016:46:55-05:00235.280119.00040.00038.28262.569003730768355990"
        );
        let pin = PinSoftware::nuevo("12345".into()).unwrap();
        assert_eq!(
            cude(&datos, &pin).unwrap().as_str(),
            "955327eb55f8bdf16d069358a063d87e1577a292cb088ec186ed60bbc38e750b7b3980659b278ead789b95f9c51a9ef7"
        );
    }

    /// §11.4.3, pág. 665-666: CUDE de una nota crédito, PIN `12301`.
    #[test]
    fn vector_cude_nota_credito_pag_666() {
        let datos = DatosCufe {
            numero: "8110007871",
            emision: fecha(datetime!(2019-01-12 07:00:00 -5)),
            valor_bruto: d("5000.00"),
            iva: d("950.00"),
            inc: d("0.00"),
            ica: d("0.00"),
            total: d("5950.00"),
            nit_emisor: "900373076",
            num_adquirente: "8355990",
            ambiente: Ambiente::Produccion,
        };
        let pin = PinSoftware::nuevo("12301".into()).unwrap();
        assert_eq!(
            cude(&datos, &pin).unwrap().as_str(),
            "907e4444decc9e59c160a2fb3b6659b33dc5b632a5008922b9a62f83f757b1c448e47f5867f2b50dbdb96f48c7681168"
        );
    }

    /// §11.4.5, pág. 668-669: CUDE de una nota débito, PIN `10201`.
    ///
    /// **Errata del anexo:** el PDF publica el hash
    /// `b9483dc2...8348ecd4`, que NO corresponde a la cadena que el mismo PDF
    /// muestra (`ND1001...102012`). Se verificó con `sha384sum` y con
    /// variantes (sin ambiente, ambiente 1, PIN duplicado, espacio final):
    /// ninguna produce ese hash. Se fija la cadena del PDF y el hash correcto
    /// de esa cadena.
    #[test]
    fn vector_cude_nota_debito_pag_669() {
        let datos = DatosCufe {
            numero: "ND1001",
            emision: fecha(datetime!(2019-01-18 10:58:00 -5)),
            valor_bruto: d("30000.00"),
            iva: d("0.00"),
            inc: d("2400.00"),
            ica: d("0.00"),
            total: d("32400.00"),
            nit_emisor: "900197264",
            num_adquirente: "10254102",
            ambiente: Ambiente::Pruebas,
        };
        assert_eq!(
            datos.cadena_publica(),
            "ND10012019-01-1810:58:00-05:0030000.00010.00042400.00030.0032400.0090019726410254102"
        );
        let pin = PinSoftware::nuevo("10201".into()).unwrap();
        let calculado = cude(&datos, &pin).unwrap();
        assert_eq!(
            calculado.as_str(),
            "3fa73a86d57d9341c536afde1f85c4efd9d4591c2c22bce4dfb0e6b0d2e83b8f047a8bde7098292e9d2493e60d1c31da"
        );
        assert_ne!(
            calculado.as_str(),
            "b9483dc2a17167feedf37b6bd67c4204e7b601933e0e389cffbd545e4d0ec370b403cbb41ff656776cb6cb5d8348ecd4",
            "errata del anexo: el hash publicado no corresponde a su cadena"
        );
    }

    /// El anexo no trae un vector numérico de `SoftwareSecurityCode` (§11.8
    /// solo da la fórmula). Vector propio, verificado con
    /// `printf %s 'abc12345SETP990000001' | sha384sum`. Los vectores reales
    /// salen de los XML de ejemplo (prueba `ejemplos_cufe` de `fe-ubl`).
    #[test]
    fn software_security_code_formula() {
        let pin = PinSoftware::nuevo("12345".into()).unwrap();
        let ssc = software_security_code("abc", &pin, "SETP990000001").unwrap();
        assert_eq!(
            ssc,
            "ef061d791ea17f22a34df2d5d18726509bcbe69139a7527a7e3d94c5d534899d5ff886f5a360c0fe87a71d600b67e3eb"
        );
        assert!(software_security_code("", &pin, "X1").is_err());
        assert!(software_security_code("abc", &pin, "SETP 1").is_err());
    }

    #[test]
    fn campos_invalidos() {
        let clave = ClaveTecnica::nueva("x".into()).unwrap();
        let base = DatosCufe {
            numero: "SETP1",
            emision: fecha(datetime!(2026-12-18 10:00 -5)),
            valor_bruto: Decimal::ZERO,
            iva: Decimal::ZERO,
            inc: Decimal::ZERO,
            ica: Decimal::ZERO,
            total: Decimal::ZERO,
            nit_emisor: "900108281",
            num_adquirente: "222222222222",
            ambiente: Ambiente::Pruebas,
        };
        assert!(cufe(&base, &clave).is_ok());
        for (numero, nit, adq, campo) in [
            ("", "1", "1", "NumFac"),
            ("SETP 1", "1", "1", "NumFac"),
            ("SETP1", "", "1", "NitOFE"),
            ("SETP1", "1", "1\n", "NumAdq"),
        ] {
            let d = DatosCufe {
                numero,
                nit_emisor: nit,
                num_adquirente: adq,
                ..base.clone()
            };
            assert_eq!(cufe(&d, &clave), Err(ErrorCrypto::CampoInvalido { campo }));
        }
    }

    /// Truncado a 2 decimales (no redondeo) en la cadena.
    #[test]
    fn montos_truncados() {
        let datos = DatosCufe {
            numero: "A1",
            emision: fecha(datetime!(2026-12-18 10:00 -5)),
            valor_bruto: d("10.129"),
            iva: d("1.999"),
            inc: Decimal::ZERO,
            ica: Decimal::ZERO,
            total: d("12.1"),
            nit_emisor: "1",
            num_adquirente: "2",
            ambiente: Ambiente::Pruebas,
        };
        assert_eq!(
            datos.cadena_publica(),
            "A12026-12-1810:00:00-05:0010.12011.99040.00030.0012.1012"
        );
    }

    #[test]
    fn ambiente_y_qr() {
        assert_eq!(Ambiente::Produccion.as_code(), "1");
        assert_eq!(Ambiente::desde_codigo("2"), Some(Ambiente::Pruebas));
        assert_eq!(Ambiente::desde_codigo("3"), None);
        assert!(Ambiente::Pruebas.url_qr().contains("catalogo-vpfe-hab"));
        assert!(!Ambiente::Produccion.url_qr().contains("-hab"));
    }

    proptest::proptest! {
        /// El CUFE es SHA-384 hex minúsculo y cambia con el secreto.
        #[test]
        fn cufe_bien_formado(centavos in 0i64..1_000_000_000_000, n in 1u32..999_999) {
            let numero = format!("SETP{n}");
            let datos = DatosCufe {
                numero: &numero,
                emision: fecha(datetime!(2026-12-18 10:00 -5)),
                valor_bruto: Decimal::new(centavos, 2),
                iva: Decimal::ZERO,
                inc: Decimal::ZERO,
                ica: Decimal::ZERO,
                total: Decimal::new(centavos, 2),
                nit_emisor: "900108281",
                num_adquirente: "222222222222",
                ambiente: Ambiente::Pruebas,
            };
            let a = cufe(&datos, &ClaveTecnica::nueva("a".into()).unwrap()).unwrap();
            let b = cude(&datos, &PinSoftware::nuevo("b".into()).unwrap()).unwrap();
            proptest::prop_assert_eq!(a.as_str().len(), 96);
            proptest::prop_assert!(a.as_str().bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
            proptest::prop_assert_ne!(a, b);
        }
    }
}
