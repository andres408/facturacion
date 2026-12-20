//! Cuerpos JSON de los `POST` y su conversión a `fe-domain`.
//!
//! El emisor **no** viene en la petición: sale del registro del emisor sobre
//! el que el cliente tiene alcance. El número y la fecha de emisión los pone
//! el servidor (número del rango en la transacción; fecha = ahora en
//! `-05:00`, que es también la fecha de la firma, regla FAD09e).
//!
//! Los montos son cadenas decimales (`"1260006.00"`), como en `fe-domain`.

use fe_domain::catalogos::{
    ConceptoNotaCredito, ConceptoNotaDebito, Moneda, TipoFactura, TipoOperacionFactura,
    TipoOperacionNotaCredito, TipoOperacionNotaDebito,
};
use fe_domain::{
    Cuerpo, Encabezado, ErrorDominio, Factura, FechaHora, MedioPago, NotaCredito, NotaDebito,
    ReferenciaFactura, Tercero,
};
use serde::Deserialize;
use time::Date;
use uuid::Uuid;

fn moneda_por_defecto() -> Moneda {
    Moneda::COP
}

/// Vista de los campos comunes a las tres clases.
#[derive(Clone, Copy)]
pub struct Comun<'a> {
    /// Prefijo del rango a usar (si el emisor tiene varios vigentes).
    pub prefijo: Option<&'a str>,
    /// `cbc:DocumentCurrencyCode`.
    pub moneda: Moneda,
    /// Adquirente.
    pub adquirente: &'a Tercero,
    /// Medios de pago.
    pub medios_pago: &'a [MedioPago],
    /// `cbc:Note`.
    pub notas: &'a [String],
    /// Líneas, descuentos, retenciones...
    pub documento: &'a Cuerpo,
}

/// Campos comunes de cada cuerpo JSON (sin `flatten`, que no se lleva con
/// `deny_unknown_fields`).
macro_rules! campos_comunes {
    ($(#[$m:meta])* pub struct $n:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty,)* }) => {
        $(#[$m])*
        pub struct $n {
            $($(#[$fm])* pub $f: $t,)*
            /// Prefijo del rango a usar (si el emisor tiene varios vigentes).
            #[serde(default)]
            pub prefijo: Option<String>,
            /// `cbc:DocumentCurrencyCode` (por defecto COP).
            #[serde(default = "moneda_por_defecto")]
            pub moneda: Moneda,
            /// Adquirente.
            pub adquirente: Tercero,
            /// Medios de pago.
            pub medios_pago: Vec<MedioPago>,
            /// `cbc:Note`.
            #[serde(default)]
            pub notas: Vec<String>,
            /// Líneas, descuentos, retenciones...
            pub documento: Cuerpo,
        }

        impl $n {
            /// Campos comunes.
            #[must_use]
            pub fn comun(&self) -> Comun<'_> {
                Comun {
                    prefijo: self.prefijo.as_deref(),
                    moneda: self.moneda,
                    adquirente: &self.adquirente,
                    medios_pago: &self.medios_pago,
                    notas: &self.notas,
                    documento: &self.documento,
                }
            }
        }
    };
}

campos_comunes! {
    /// `POST /v1/facturas`.
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SolicitudFactura {
        /// `cbc:InvoiceTypeCode`.
        pub tipo: TipoFactura,
        /// `cbc:CustomizationID`.
        pub operacion: TipoOperacionFactura,
        /// `cbc:DueDate`.
        #[serde(default)]
        pub vencimiento: Option<Date>,
    }
}

/// Referencia a la factura corregida.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum ReferenciaSolicitud {
    /// Una factura emitida por esta API (se toman número, CUFE y fecha).
    Documento {
        /// Id devuelto por `POST /v1/facturas`.
        documento_id: Uuid,
    },
    /// Una factura externa (otro sistema), con sus datos.
    Externa(ReferenciaFactura),
}

/// Periodo de las notas sin referencia (22 / 32).
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeriodoSolicitud {
    /// Inicio.
    pub inicio: Date,
    /// Fin.
    pub fin: Date,
}

campos_comunes! {
    /// `POST /v1/notas-credito`.
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SolicitudNotaCredito {
        /// `cbc:CustomizationID` (20 con referencia, 22 sin).
        pub operacion: TipoOperacionNotaCredito,
        /// `DiscrepancyResponse/ResponseCode`.
        pub concepto: ConceptoNotaCredito,
        /// Factura corregida (obligatoria con 20).
        #[serde(default)]
        pub referencia: Option<ReferenciaSolicitud>,
        /// Periodo (obligatorio con 22).
        #[serde(default)]
        pub periodo: Option<PeriodoSolicitud>,
    }
}

campos_comunes! {
    /// `POST /v1/notas-debito`.
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SolicitudNotaDebito {
        /// `cbc:CustomizationID` (30 con referencia, 32 sin).
        pub operacion: TipoOperacionNotaDebito,
        /// `DiscrepancyResponse/ResponseCode`.
        pub concepto: ConceptoNotaDebito,
        /// Factura corregida (obligatoria con 30).
        #[serde(default)]
        pub referencia: Option<ReferenciaSolicitud>,
        /// Periodo (obligatorio con 32).
        #[serde(default)]
        pub periodo: Option<PeriodoSolicitud>,
    }
}

/// Petición de cualquiera de las tres clases.
#[derive(Clone)]
pub enum Solicitud {
    /// Factura.
    Factura(SolicitudFactura),
    /// Nota crédito.
    NotaCredito(SolicitudNotaCredito),
    /// Nota débito.
    NotaDebito(SolicitudNotaDebito),
}

/// Documento de dominio validado y calculado.
pub enum DocumentoDominio {
    /// Factura.
    Factura(Factura),
    /// Nota crédito.
    NotaCredito(NotaCredito),
    /// Nota débito.
    NotaDebito(NotaDebito),
}

impl DocumentoDominio {
    /// Cuerpo y totales.
    #[must_use]
    pub fn documento(&self) -> &fe_domain::Documento {
        match self {
            Self::Factura(f) => f.documento(),
            Self::NotaCredito(n) => n.documento(),
            Self::NotaDebito(n) => n.documento(),
        }
    }
}

impl Solicitud {
    /// Campos comunes.
    #[must_use]
    pub fn comun(&self) -> Comun<'_> {
        match self {
            Self::Factura(s) => s.comun(),
            Self::NotaCredito(s) => s.comun(),
            Self::NotaDebito(s) => s.comun(),
        }
    }

    /// Referencia pedida (notas).
    #[must_use]
    pub fn referencia(&self) -> Option<&ReferenciaSolicitud> {
        match self {
            Self::Factura(_) => None,
            Self::NotaCredito(s) => s.referencia.as_ref(),
            Self::NotaDebito(s) => s.referencia.as_ref(),
        }
    }

    /// Periodo (notas sin referencia).
    #[must_use]
    pub fn periodo(&self) -> Option<fe_ubl::Periodo> {
        let p = match self {
            Self::Factura(_) => None,
            Self::NotaCredito(s) => s.periodo,
            Self::NotaDebito(s) => s.periodo,
        }?;
        Some(fe_ubl::Periodo {
            inicio: p.inicio,
            fin: p.fin,
        })
    }

    /// `true` si es una factura de contingencia tipo 03 (CUDE con el PIN).
    #[must_use]
    pub fn usa_pin_en_cufe(&self) -> bool {
        match self {
            Self::Factura(s) => s.tipo == TipoFactura::Talonario,
            _ => true,
        }
    }

    /// Valida y calcula el documento con el número, la emisión, el emisor y
    /// la referencia ya resueltos.
    ///
    /// # Errors
    /// [`ErrorDominio`].
    pub fn construir(
        &self,
        numero: &str,
        emision: FechaHora,
        emisor: &Tercero,
        referencia: Option<ReferenciaFactura>,
    ) -> Result<DocumentoDominio, ErrorDominio> {
        let c = self.comun();
        let encabezado = Encabezado {
            numero: numero.to_owned(),
            emision,
            moneda: c.moneda,
            emisor: emisor.clone(),
            adquirente: c.adquirente.clone(),
            medios_pago: c.medios_pago.to_vec(),
            notas: c.notas.to_vec(),
        };
        let cuerpo = c.documento.clone();
        Ok(match self {
            Self::Factura(s) => DocumentoDominio::Factura(Factura::nueva(
                encabezado,
                s.tipo,
                s.operacion,
                s.vencimiento,
                cuerpo,
            )?),
            Self::NotaCredito(s) => DocumentoDominio::NotaCredito(NotaCredito::nueva(
                encabezado,
                s.operacion,
                s.concepto,
                referencia,
                cuerpo,
            )?),
            Self::NotaDebito(s) => DocumentoDominio::NotaDebito(NotaDebito::nueva(
                encabezado,
                s.operacion,
                s.concepto,
                referencia,
                cuerpo,
            )?),
        })
    }
}
