//! Catálogos DIAN (anexo 1.9, §13).
//!
//! - Catálogos pequeños: `enum` con `TryFrom<&str>`, [`as_code`](Tributo::as_code)
//!   y `nombre()`, escritos a mano desde las tablas `.xlsx` del anexo.
//! - Catálogos grandes: newtypes validados contra tablas generadas por
//!   `scripts/generar-catalogos.py` en el módulo privado `generado` (búsqueda binaria).
//!
//! Diferencias entre `.gc` y `.xlsx`: ver `crates/fe-domain/CATALOGOS.md`.
//! Todos se serializan como su código DIAN.

// Archivos generados por scripts/generar-catalogos.py: rustfmt no los toca
// para que `--check` del generador siga siendo exacto.
#[rustfmt::skip]
mod generado;

use crate::error::ErrorCatalogo;

/// Define un `enum` de catálogo con su código y nombre oficial.
macro_rules! catalogo {
    (
        $(#[$meta:meta])*
        $nombre:ident {
            $( $(#[$vmeta:meta])* $variante:ident = $codigo:literal $(| $alias:literal)* => $texto:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
        #[serde(try_from = "String", into = "&'static str")]
        pub enum $nombre {
            $( $(#[$vmeta])* #[doc = concat!("`", $codigo, "`: ", $texto, ".")] $variante ),+
        }

        impl $nombre {
            /// Todas las variantes, en el orden del anexo.
            pub const TODOS: &'static [Self] = &[$(Self::$variante),+];

            /// Código DIAN.
            #[must_use]
            pub const fn as_code(self) -> &'static str {
                match self { $(Self::$variante => $codigo),+ }
            }

            /// Nombre oficial según la tabla del anexo.
            #[must_use]
            pub const fn nombre(self) -> &'static str {
                match self { $(Self::$variante => $texto),+ }
            }
        }

        impl TryFrom<&str> for $nombre {
            type Error = ErrorCatalogo;
            fn try_from(codigo: &str) -> Result<Self, Self::Error> {
                match codigo {
                    $( $codigo $(| $alias)* => Ok(Self::$variante), )+
                    otro => Err(ErrorCatalogo::nuevo(stringify!($nombre), otro)),
                }
            }
        }

        impl TryFrom<String> for $nombre {
            type Error = ErrorCatalogo;
            fn try_from(codigo: String) -> Result<Self, Self::Error> {
                Self::try_from(codigo.as_str())
            }
        }

        impl From<$nombre> for &'static str {
            fn from(v: $nombre) -> Self {
                v.as_code()
            }
        }

        impl std::fmt::Display for $nombre {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_code())
            }
        }
    };
}

catalogo! {
    /// Tipo de documento de identificación (§13.2.1, `@schemeName`).
    /// Incluye `10`, `47` y `48`, que el `.gc` no trae.
    TipoDocumentoIdentidad {
        CertificadoNacidoVivo = "10" => "Certificado de nacido vivo",
        RegistroCivil = "11" => "Registro civil",
        TarjetaIdentidad = "12" => "Tarjeta de identidad",
        CedulaCiudadania = "13" => "Cédula de ciudadanía",
        TarjetaExtranjeria = "21" => "Tarjeta de extranjería",
        CedulaExtranjeria = "22" => "Cédula de extranjería",
        Nit = "31" => "NIT",
        Pasaporte = "41" => "Pasaporte",
        DocumentoExtranjero = "42" => "Documento de identificación extranjero",
        Pep = "47" => "PEP (Permiso Especial de Permanencia)",
        Ppt = "48" => "PPT (Permiso Protección Temporal)",
        NitOtroPais = "50" => "NIT de otro país",
        Nuip = "91" => "NUIP",
    }
}

catalogo! {
    /// Tipo de organización jurídica (§13.2.3, `cbc:AdditionalAccountID`).
    TipoOrganizacion {
        PersonaJuridica = "1" => "Persona Jurídica y asimiladas",
        PersonaNatural = "2" => "Persona Natural y asimiladas",
    }
}

catalogo! {
    /// Responsabilidades fiscales (§13.2.6.1, `cbc:TaxLevelCode`).
    ResponsabilidadFiscal {
        GranContribuyente = "O-13" => "Gran contribuyente",
        Autorretenedor = "O-15" => "Autorretenedor",
        AgenteRetencionIva = "O-23" => "Agente de retención IVA",
        RegimenSimple = "O-47" => "Régimen simple de tributación",
        ImpuestoVentas = "O-48" => "Impuesto sobre las ventas",
        NoResponsableIva = "O-49" => "No responsable de IVA",
        NoAplica = "R-99-PN" => "No aplica – Otros",
    }
}

catalogo! {
    /// Tributo del tercero en `PartyTaxScheme` (§13.2.6.2): su régimen frente a IVA/INC.
    RegimenTributario {
        Iva = "01" => "IVA",
        Inc = "04" => "INC",
        IvaEInc = "ZA" => "IVA e INC",
        NoAplica = "ZZ" => "No aplica",
    }
}

catalogo! {
    /// Tributos (§13.2.2, `cac:TaxScheme/cbc:ID`).
    Tributo {
        Iva = "01" => "IVA",
        IcNominal = "02" => "IC",
        Ica = "03" => "ICA",
        Inc = "04" => "INC",
        ReteIva = "05" => "ReteIVA",
        ReteRenta = "06" => "ReteRenta",
        ReteIca = "07" => "ReteICA",
        IcPorcentual = "08" => "IC Porcentual",
        FtoHorticultura = "20" => "FtoHorticultura",
        Timbre = "21" => "Timbre",
        IncBolsas = "22" => "INC Bolsas",
        IncCarbono = "23" => "INCarbono",
        IncCombustibles = "24" => "INCombustibles",
        SobretasaCombustibles = "25" => "Sobretasa Combustibles",
        Sordicom = "26" => "Sordicom",
        IcDatos = "30" => "IC Datos",
        Icl = "32" => "ICL",
        Inpp = "33" => "INPP",
        Ibua = "34" => "IBUA",
        Icui = "35" => "ICUI",
        AdValorem = "36" => "ADV",
        Otro = "ZZ" => "Nombre de la figura tributaria",
    }
}

impl Tributo {
    /// `true` para las retenciones (ReteIVA, ReteRenta, ReteICA), que van en
    /// `WithholdingTaxTotal` y no afectan `LegalMonetaryTotal`.
    #[must_use]
    pub const fn es_retencion(self) -> bool {
        matches!(self, Self::ReteIva | Self::ReteRenta | Self::ReteIca)
    }

    /// Divisor de la tarifa porcentual: 1000 para ICA y ReteICA (tarifa por
    /// mil, nota (***) de §13.2.2: "dividida por cien y [...] nuevamente por
    /// diez"), 100 para el resto.
    #[must_use]
    pub const fn divisor_tarifa(self) -> u32 {
        match self {
            Self::Ica | Self::ReteIca => 1000,
            _ => 100,
        }
    }

    /// Tributos con fórmulas especiales (§13.2.2 notas (****) y (*****), anexo
    /// pág. 430-431) que esta versión no calcula.
    #[must_use]
    pub const fn requiere_formula_especial(self) -> bool {
        matches!(self, Self::Ibua | Self::Icui | Self::Inpp)
    }

    /// `true` si el tributo se expresa en valor por unidad (nominal).
    #[must_use]
    pub const fn es_nominal(self) -> bool {
        matches!(
            self,
            Self::IcNominal
                | Self::IncBolsas
                | Self::IncCarbono
                | Self::IncCombustibles
                | Self::SobretasaCombustibles
                | Self::Sordicom
        )
    }

    /// `true` si el tributo solo admite tarifa porcentual.
    #[must_use]
    pub const fn es_porcentual(self) -> bool {
        matches!(
            self,
            Self::Iva
                | Self::Ica
                | Self::Inc
                | Self::ReteIva
                | Self::ReteRenta
                | Self::ReteIca
                | Self::IcPorcentual
                | Self::AdValorem
        )
    }
}

catalogo! {
    /// Tipo de factura (§13.1.3, `cbc:InvoiceTypeCode`).
    TipoFactura {
        Venta = "01" => "Factura electrónica de Venta",
        Exportacion = "02" => "Factura electrónica de venta - exportación",
        Talonario = "03" => "Instrumento electrónico de transmisión – tipo 03",
        ContingenciaDian = "04" => "Factura electrónica de Venta - tipo 04",
    }
}

catalogo! {
    /// Tipo de operación de la factura (§13.1.5.1, `cbc:CustomizationID`).
    TipoOperacionFactura {
        Aiu = "09" => "AIU",
        Estandar = "10" => "Estándar",
        Mandatos = "11" => "Mandatos",
        Transporte = "12" => "Transporte",
        Notarios = "14" => "Notarios",
        CompraDivisas = "15" => "Compra Divisas",
        VentaDivisas = "16" => "Venta Divisas",
    }
}

catalogo! {
    /// Tipo de operación de la nota crédito (§13.1.5.2, `cbc:CustomizationID`).
    TipoOperacionNotaCredito {
        ConReferencia = "20" => "Nota Crédito que referencia una factura electrónica",
        SinReferencia = "22" => "Nota Crédito sin referencia a una factura electrónica",
    }
}

catalogo! {
    /// Tipo de operación de la nota débito (§13.1.5.3, `cbc:CustomizationID`).
    TipoOperacionNotaDebito {
        ConReferencia = "30" => "Nota Débito que referencia una factura electrónica",
        SinReferencia = "32" => "Nota Débito sin referencia a una factura electrónica",
    }
}

catalogo! {
    /// Forma de pago (§13.3.4.1, `cac:PaymentMeans/cbc:ID`).
    FormaPago {
        Contado = "1" => "Contado",
        Credito = "2" => "Crédito",
    }
}

catalogo! {
    /// Códigos de descuento y recargo (§13.3.8, `cbc:AllowanceChargeReasonCode`).
    CodigoDescuentoCargo {
        DescuentoNoCondicionado = "00" => "Descuento no condicionado",
        DescuentoCondicionado = "01" => "Descuento condicionado",
        RecargoNoCondicionado = "02" => "Recargo no condicionado",
        /// Se usa para informar propinas.
        RecargoCondicionado = "03" => "Recargo condicionado",
    }
}

impl CodigoDescuentoCargo {
    /// `true` para los códigos de recargo (`02`, `03`).
    #[must_use]
    pub const fn es_cargo(self) -> bool {
        matches!(
            self,
            Self::RecargoNoCondicionado | Self::RecargoCondicionado
        )
    }
}

catalogo! {
    /// Concepto de corrección de la nota crédito (§13.2.4, `cbc:ResponseCode`).
    ConceptoNotaCredito {
        DevolucionParcial = "1" => "Devolución parcial de los bienes y/o no aceptación parcial del servicio",
        Anulacion = "2" => "Anulación de factura electrónica",
        Rebaja = "3" => "Rebaja o descuento parcial o total",
        AjustePrecio = "4" => "Ajuste de precio",
        DescuentoProntoPago = "5" => "Descuento comercial por pronto pago",
        DescuentoVolumen = "6" => "Descuento comercial por volumen de ventas",
    }
}

catalogo! {
    /// Concepto de corrección de la nota débito (§13.2.5, `cbc:ResponseCode`).
    ConceptoNotaDebito {
        Intereses = "1" => "Intereses",
        GastosPorCobrar = "2" => "Gastos por cobrar",
        CambioValor = "3" => "Cambio del valor",
        Otros = "4" => "Otros",
    }
}

catalogo! {
    /// Precio de referencia para muestras gratis (§13.3.10, `cbc:PriceTypeCode`).
    /// Se emite `01`-`03` y se acepta también `1`-`3` (así aparece en el `.xlsx`).
    TipoPrecioReferencia {
        ValorComercial = "01" | "1" => "Valor comercial",
        ValorInventarios = "02" | "2" => "Valor en inventarios",
        OtroValor = "03" | "3" => "Otro valor",
    }
}

/// Define un newtype validado contra una tabla generada.
macro_rules! tabla {
    ($(#[$meta:meta])* $nombre:ident, $modulo:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $nombre(&'static str);

        impl serde::Serialize for $nombre {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.0)
            }
        }

        impl<'de> serde::Deserialize<'de> for $nombre {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let codigo = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
                Self::try_from(codigo.as_ref()).map_err(serde::de::Error::custom)
            }
        }

        impl $nombre {
            /// Código DIAN.
            #[must_use]
            pub const fn as_code(self) -> &'static str {
                self.0
            }

            /// Nombre oficial según la tabla del anexo.
            #[must_use]
            pub fn nombre(self) -> &'static str {
                generado::$modulo::CODIGOS
                    .binary_search(&self.0)
                    .ok()
                    .and_then(|i| generado::$modulo::NOMBRES.get(i).copied())
                    .unwrap_or("")
            }
        }

        impl TryFrom<&str> for $nombre {
            type Error = ErrorCatalogo;
            fn try_from(codigo: &str) -> Result<Self, Self::Error> {
                generado::$modulo::CODIGOS
                    .binary_search(&codigo)
                    .ok()
                    .and_then(|i| generado::$modulo::CODIGOS.get(i).copied())
                    .map(Self)
                    .ok_or_else(|| ErrorCatalogo::nuevo(stringify!($nombre), codigo))
            }
        }

        impl TryFrom<String> for $nombre {
            type Error = ErrorCatalogo;
            fn try_from(codigo: String) -> Result<Self, Self::Error> {
                Self::try_from(codigo.as_str())
            }
        }

        impl From<$nombre> for &'static str {
            fn from(v: $nombre) -> Self {
                v.0
            }
        }

        impl std::fmt::Display for $nombre {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
    };
}

tabla!(
    /// Unidad de cantidad UN/ECE Rec. 20 (§13.3.6, `@unitCode`).
    UnidadMedida,
    unidades
);
tabla!(
    /// Municipio DANE de 5 dígitos (§13.4.3).
    Municipio,
    municipios
);
tabla!(
    /// Departamento de Colombia, 2 dígitos ("05") (§13.4.2).
    Departamento,
    departamentos
);
tabla!(
    /// Moneda ISO 4217 (§13.3.3, `@currencyID`).
    Moneda,
    monedas
);
tabla!(
    /// País ISO 3166-1 alfa-2 (§13.4.1).
    Pais,
    paises
);
tabla!(
    /// Medio de pago (§13.3.4.2, `cbc:PaymentMeansCode`).
    CodigoMedioPago,
    medios_pago
);

impl Municipio {
    /// Departamento al que pertenece (primeros 2 dígitos del código DANE).
    #[must_use]
    pub fn departamento(self) -> Option<Departamento> {
        self.0.get(..2).and_then(|c| Departamento::try_from(c).ok())
    }
}

impl Moneda {
    /// Peso colombiano.
    pub const COP: Self = Self("COP");
}

impl Pais {
    /// Colombia.
    pub const CO: Self = Self("CO");
}

impl UnidadMedida {
    /// `94`: unidad (la usan los XML de ejemplo para bienes).
    pub const UNIDAD: Self = Self("94");
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    #[test]
    fn enums_ida_y_vuelta() {
        fn verificar<T>(todos: &[T])
        where
            T: Copy + PartialEq + std::fmt::Debug + for<'a> TryFrom<&'a str> + Into<&'static str>,
        {
            for v in todos {
                let codigo: &'static str = (*v).into();
                assert_eq!(T::try_from(codigo).ok(), Some(*v), "{codigo}");
            }
        }
        verificar(TipoDocumentoIdentidad::TODOS);
        verificar(TipoOrganizacion::TODOS);
        verificar(ResponsabilidadFiscal::TODOS);
        verificar(RegimenTributario::TODOS);
        verificar(Tributo::TODOS);
        verificar(TipoFactura::TODOS);
        verificar(TipoOperacionFactura::TODOS);
        verificar(TipoOperacionNotaCredito::TODOS);
        verificar(TipoOperacionNotaDebito::TODOS);
        verificar(FormaPago::TODOS);
        verificar(CodigoDescuentoCargo::TODOS);
        verificar(ConceptoNotaCredito::TODOS);
        verificar(ConceptoNotaDebito::TODOS);
        verificar(TipoPrecioReferencia::TODOS);
    }

    #[test]
    fn enums_rechazan_codigos_desconocidos() {
        assert!(Tributo::try_from("99").is_err());
        assert!(Tributo::try_from("1").is_err());
        assert!(TipoOperacionNotaCredito::try_from("23").is_err());
        assert!(TipoOperacionNotaDebito::try_from("33").is_err());
        assert!(TipoOperacionFactura::try_from("05").is_err());
        assert!(ConceptoNotaCredito::try_from("7").is_err());
        assert!(ConceptoNotaDebito::try_from("5").is_err());
        assert!(ResponsabilidadFiscal::try_from("ZZ").is_err());
        let e = Tributo::try_from("XX").unwrap_err();
        assert_eq!(e.catalogo, "Tributo");
    }

    #[test]
    fn tipos_documento_que_faltan_en_el_gc() {
        for c in ["10", "47", "48"] {
            assert!(TipoDocumentoIdentidad::try_from(c).is_ok(), "{c}");
        }
        assert_eq!(TipoDocumentoIdentidad::TODOS.len(), 13);
    }

    #[test]
    fn precio_referencia_acepta_ambas_formas() {
        assert_eq!(
            TipoPrecioReferencia::try_from("1").ok(),
            Some(TipoPrecioReferencia::ValorComercial)
        );
        assert_eq!(
            TipoPrecioReferencia::try_from("01").ok(),
            Some(TipoPrecioReferencia::ValorComercial)
        );
        assert_eq!(TipoPrecioReferencia::OtroValor.as_code(), "03");
    }

    #[test]
    fn clasificacion_de_tributos() {
        assert!(Tributo::ReteRenta.es_retencion());
        assert!(!Tributo::Iva.es_retencion());
        assert_eq!(Tributo::Ica.divisor_tarifa(), 1000);
        assert_eq!(Tributo::Iva.divisor_tarifa(), 100);
        for t in [Tributo::Ibua, Tributo::Icui, Tributo::Inpp] {
            assert!(t.requiere_formula_especial());
        }
        for t in Tributo::TODOS {
            assert!(!(t.es_nominal() && t.es_porcentual()), "{t}");
        }
    }

    #[test]
    fn tablas_generadas() {
        assert!(Departamento::try_from("05").is_ok());
        assert!(Departamento::try_from("5").is_err());
        assert_eq!(
            Departamento::try_from("11").map(Departamento::nombre).ok(),
            Some("Bogotá")
        );
        let medellin = Municipio::try_from("05001").unwrap();
        assert_eq!(
            medellin.departamento().map(Departamento::as_code),
            Some("05")
        );
        assert!(Municipio::try_from("11001").is_ok());
        assert!(
            Municipio::try_from("27086").is_ok(),
            "Belén de Bajirá, solo en el xlsx"
        );
        assert!(Municipio::try_from("99999").is_err());
        assert!(Moneda::try_from("COP").is_ok());
        assert!(Moneda::try_from("VES").is_ok());
        assert!(Moneda::try_from("VES7").is_err(), "error del .gc");
        assert!(Pais::try_from("CO").is_ok());
        assert!(Pais::try_from("XX").is_err());
        for u in ["94", "NIU", "EA", "KGM", "LTR", "MLT", "GRM", "DAY", "ZZ"] {
            assert!(UnidadMedida::try_from(u).is_ok(), "{u}");
        }
        assert!(UnidadMedida::try_from("1ª").is_err());
        for m in ["1", "10", "42", "47", "48", "49", "ZZZ"] {
            assert!(CodigoMedioPago::try_from(m).is_ok(), "{m}");
        }
        assert_eq!(
            Moneda::COP.nombre(),
            Moneda::try_from("COP").unwrap().nombre()
        );
        assert!(Pais::try_from(Pais::CO.as_code()).is_ok());
        assert!(UnidadMedida::try_from(UnidadMedida::UNIDAD.as_code()).is_ok());
    }

    #[test]
    fn tablas_ordenadas_y_alineadas() {
        fn verificar(codigos: &[&str], nombres: &[&str]) {
            assert_eq!(codigos.len(), nombres.len());
            assert!(codigos.windows(2).all(|w| w[0] < w[1]), "orden estricto");
        }
        verificar(&generado::unidades::CODIGOS, &generado::unidades::NOMBRES);
        verificar(
            &generado::municipios::CODIGOS,
            &generado::municipios::NOMBRES,
        );
        verificar(
            &generado::departamentos::CODIGOS,
            &generado::departamentos::NOMBRES,
        );
        verificar(&generado::monedas::CODIGOS, &generado::monedas::NOMBRES);
        verificar(&generado::paises::CODIGOS, &generado::paises::NOMBRES);
        verificar(
            &generado::medios_pago::CODIGOS,
            &generado::medios_pago::NOMBRES,
        );
        assert_eq!(generado::departamentos::CODIGOS.len(), 33);
    }

    #[test]
    fn municipios_pertenecen_a_un_departamento() {
        for c in generado::municipios::CODIGOS {
            let m = Municipio::try_from(c).unwrap();
            assert!(m.departamento().is_some(), "{c}");
        }
    }

    /// Falla si un `.gc` o `.xlsx` de la Caja de herramientas cambió sin
    /// regenerar con `python3 -I scripts/generar-catalogos.py`.
    #[test]
    fn sha256_de_fuentes() {
        let raiz = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fuentes = [
            (generado::unidades::FUENTE_GC, generado::unidades::SHA256_GC),
            (
                generado::unidades::FUENTE_XLSX,
                generado::unidades::SHA256_XLSX,
            ),
            (
                generado::municipios::FUENTE_GC,
                generado::municipios::SHA256_GC,
            ),
            (
                generado::municipios::FUENTE_XLSX,
                generado::municipios::SHA256_XLSX,
            ),
            (
                generado::departamentos::FUENTE_GC,
                generado::departamentos::SHA256_GC,
            ),
            (
                generado::departamentos::FUENTE_XLSX,
                generado::departamentos::SHA256_XLSX,
            ),
            (generado::monedas::FUENTE_GC, generado::monedas::SHA256_GC),
            (
                generado::monedas::FUENTE_XLSX,
                generado::monedas::SHA256_XLSX,
            ),
            (generado::paises::FUENTE_GC, generado::paises::SHA256_GC),
            (generado::paises::FUENTE_XLSX, generado::paises::SHA256_XLSX),
            (
                generado::medios_pago::FUENTE_GC,
                generado::medios_pago::SHA256_GC,
            ),
            (
                generado::medios_pago::FUENTE_XLSX,
                generado::medios_pago::SHA256_XLSX,
            ),
        ];
        for (ruta, esperado) in fuentes {
            let bytes = std::fs::read(raiz.join(ruta))
                .unwrap_or_else(|e| panic!("no se pudo leer {ruta}: {e}"));
            let hex: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                hex, esperado,
                "{ruta} cambió: regenerar con `python3 -I scripts/generar-catalogos.py`"
            );
        }
    }

    #[test]
    fn serde_como_codigo() {
        let json = serde_json::to_string(&Tributo::Iva).unwrap();
        assert_eq!(json, "\"01\"");
        let t: Tributo = serde_json::from_str("\"22\"").unwrap();
        assert_eq!(t, Tributo::IncBolsas);
        assert!(serde_json::from_str::<Tributo>("\"98\"").is_err());
        let m: Municipio = serde_json::from_str("\"05001\"").unwrap();
        assert_eq!(serde_json::to_string(&m).unwrap(), "\"05001\"");
        assert!(serde_json::from_str::<Municipio>("\"00000\"").is_err());
    }
}
