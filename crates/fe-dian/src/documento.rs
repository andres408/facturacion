//! Documento firmado listo para enviar: XML y los metadatos que el cliente
//! necesita (ambiente, CUFE/CUDE, NIT emisor), leídos del propio XML.

use fe_crypto::Ambiente;
use fe_ubl::leer::{Nodo, leer};

use crate::anexo::{MAX_NOMBRE_ARCHIVO, MAX_XML_BYTES};
use crate::error::ErrorDian;

/// Clase de documento (elemento raíz).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClaseDocumento {
    /// `Invoice`.
    Factura,
    /// `CreditNote`.
    NotaCredito,
    /// `DebitNote`.
    NotaDebito,
    /// `ApplicationResponse` (evento).
    Evento,
}

impl ClaseDocumento {
    /// Nombre del elemento raíz.
    #[must_use]
    pub const fn raiz(self) -> &'static str {
        match self {
            Self::Factura => "Invoice",
            Self::NotaCredito => "CreditNote",
            Self::NotaDebito => "DebitNote",
            Self::Evento => "ApplicationResponse",
        }
    }

    fn desde_raiz(r: &str) -> Option<Self> {
        match r {
            "Invoice" => Some(Self::Factura),
            "CreditNote" => Some(Self::NotaCredito),
            "DebitNote" => Some(Self::NotaDebito),
            "ApplicationResponse" => Some(Self::Evento),
            _ => None,
        }
    }
}

/// XML firmado con sus metadatos. `Debug` no muestra el XML (trae datos
/// personales del adquirente).
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentoFirmado {
    nombre: String,
    xml: Vec<u8>,
    clase: ClaseDocumento,
    cufe: String,
    numero: String,
    nit_emisor: String,
    ambiente: Ambiente,
}

impl std::fmt::Debug for DocumentoFirmado {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentoFirmado")
            .field("nombre", &self.nombre)
            .field("clase", &self.clase)
            .field("cufe", &self.cufe)
            .field("ambiente", &self.ambiente)
            .field("bytes", &self.xml.len())
            .finish_non_exhaustive()
    }
}

fn texto<'a>(n: &'a Nodo, ruta: &[&str]) -> Option<&'a str> {
    n.texto_en(ruta).filter(|t| !t.is_empty())
}

impl DocumentoFirmado {
    /// Lee los metadatos de `xml` (sin DTD ni entidades externas).
    /// `nombre` es el nombre del archivo dentro del ZIP (con `.xml`).
    ///
    /// # Errors
    /// [`ErrorDian::Documento`] si el nombre no es válido, el XML pasa de
    /// 500 KB (ZA01), no se puede leer o le falta `cbc:UUID`, `cbc:ID`,
    /// `cbc:ProfileExecutionID` o el NIT del emisor.
    pub fn nuevo(nombre: impl Into<String>, xml: Vec<u8>) -> Result<Self, ErrorDian> {
        let nombre = nombre.into();
        let valido = nombre.len() <= MAX_NOMBRE_ARCHIVO
            && nombre.ends_with(".xml")
            && !nombre.contains("..")
            && nombre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !valido {
            return Err(ErrorDian::Documento("nombre de archivo inválido"));
        }
        if xml.len() > MAX_XML_BYTES {
            return Err(ErrorDian::Documento("el XML pasa de 500 KB (ZA01)"));
        }
        let texto_xml =
            std::str::from_utf8(&xml).map_err(|_| ErrorDian::Documento("el XML no es UTF-8"))?;
        let raiz = leer(texto_xml).map_err(|_| ErrorDian::Documento("XML ilegible"))?;
        let clase = ClaseDocumento::desde_raiz(&raiz.nombre)
            .ok_or(ErrorDian::Documento("raíz no admitida"))?;
        let cufe = texto(&raiz, &["UUID"])
            .ok_or(ErrorDian::Documento("falta cbc:UUID"))?
            .to_owned();
        let numero = texto(&raiz, &["ID"])
            .ok_or(ErrorDian::Documento("falta cbc:ID"))?
            .to_owned();
        let ambiente = texto(&raiz, &["ProfileExecutionID"])
            .and_then(Ambiente::desde_codigo)
            .ok_or(ErrorDian::Documento("cbc:ProfileExecutionID inválido"))?;
        let emisor = match clase {
            ClaseDocumento::Evento => &["SenderParty", "PartyTaxScheme", "CompanyID"][..],
            _ => &[
                "AccountingSupplierParty",
                "Party",
                "PartyTaxScheme",
                "CompanyID",
            ][..],
        };
        let nit_emisor = texto(&raiz, emisor)
            .ok_or(ErrorDian::Documento("falta el NIT del emisor"))?
            .to_owned();
        Ok(Self {
            nombre,
            xml,
            clase,
            cufe,
            numero,
            nit_emisor,
            ambiente,
        })
    }

    /// Nombre del archivo en el ZIP.
    #[must_use]
    pub fn nombre(&self) -> &str {
        &self.nombre
    }

    /// XML firmado.
    #[must_use]
    pub fn xml(&self) -> &[u8] {
        &self.xml
    }

    /// Clase.
    #[must_use]
    pub fn clase(&self) -> ClaseDocumento {
        self.clase
    }

    /// CUFE/CUDE (`cbc:UUID`).
    #[must_use]
    pub fn cufe(&self) -> &str {
        &self.cufe
    }

    /// Número (`cbc:ID`).
    #[must_use]
    pub fn numero(&self) -> &str {
        &self.numero
    }

    /// NIT del emisor (sin DV).
    #[must_use]
    pub fn nit_emisor(&self) -> &str {
        &self.nit_emisor
    }

    /// `cbc:ProfileExecutionID`.
    #[must_use]
    pub fn ambiente(&self) -> Ambiente {
        self.ambiente
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const XML: &str = concat!(
        "<Invoice xmlns:cbc='c' xmlns:cac='a'><cbc:ProfileExecutionID>2</cbc:ProfileExecutionID>",
        "<cbc:ID>SETP1</cbc:ID><cbc:UUID>abc</cbc:UUID><cac:AccountingSupplierParty><cac:Party>",
        "<cac:PartyTaxScheme><cbc:CompanyID>900373076</cbc:CompanyID></cac:PartyTaxScheme>",
        "</cac:Party></cac:AccountingSupplierParty></Invoice>"
    );

    #[test]
    fn metadatos() {
        let d = DocumentoFirmado::nuevo("fv1.xml", XML.as_bytes().to_vec());
        let d = d.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.clase(), ClaseDocumento::Factura);
        assert_eq!(d.cufe(), "abc");
        assert_eq!(d.numero(), "SETP1");
        assert_eq!(d.nit_emisor(), "900373076");
        assert_eq!(d.ambiente(), Ambiente::Pruebas);
        let dbg = format!("{d:?}");
        assert!(
            !dbg.contains("900373076") && !dbg.contains("<Invoice"),
            "{dbg}"
        );
    }

    #[test]
    fn rechazos() {
        let x = XML.as_bytes().to_vec();
        assert!(DocumentoFirmado::nuevo("../fv1.xml", x.clone()).is_err());
        assert!(DocumentoFirmado::nuevo("fv1.zip", x.clone()).is_err());
        assert!(DocumentoFirmado::nuevo("fv1.xml", vec![b' '; MAX_XML_BYTES + 1]).is_err());
        let sin_perfil = XML.replace("<cbc:ProfileExecutionID>2</cbc:ProfileExecutionID>", "");
        assert!(DocumentoFirmado::nuevo("fv1.xml", sin_perfil.into_bytes()).is_err());
        let dtd = format!("<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>{XML}");
        assert!(DocumentoFirmado::nuevo("fv1.xml", dtd.into_bytes()).is_err());
    }
}
