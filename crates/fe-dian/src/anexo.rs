//! Constantes del anexo técnico 1.9 (§7) y de los requisitos del proyecto.

/// URL del servicio en habilitación (requisitos del proyecto; el anexo
/// remite al catálogo de participantes, pág. 710). Confirmar antes de usar.
pub const URL_HABILITACION: &str = "https://vpfe-hab.dian.gov.co/WcfDianCustomerServices.svc";

/// URL del servicio en producción (requisitos del proyecto; confirmar en el
/// catálogo de participantes).
pub const URL_PRODUCCION: &str = "https://vpfe.dian.gov.co/WcfDianCustomerServices.svc";

/// Prefijo de `wsa:Action` (pág. 332, 336, 344, 350, 354, 358).
pub const PREFIJO_ACCION: &str = "http://wcf.dian.colombia/IWcfDianCustomerServices/";

/// Tamaño máximo de un XML (regla ZA01, pág. 632: 500 KB).
pub const MAX_XML_BYTES: usize = 500 * 1024;

/// Tamaño máximo del ZIP según el anexo (`contentFile`, pág. 327: 50 MB).
pub const MAX_ZIP_ANEXO: usize = 50 * 1024 * 1024;

/// Tamaño máximo del ZIP que este cliente envía: su Base64 más el sobre
/// debe caber en el límite de 10 MiB del canonicalizador de `fe-crypto`
/// (la firma WS-Security lee el sobre completo).
pub const MAX_ZIP_BYTES: usize = 7 * 1024 * 1024;

/// Documentos por ZIP en `SendBillAsync` (pág. 325-326) y en el set.
pub const MAX_DOCUMENTOS_LOTE: usize = 50;

/// Longitud máxima de `fileName` (pág. 327).
pub const MAX_NOMBRE_ARCHIVO: usize = 100;

/// Métodos del servicio web (§7.1, pág. 321).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Metodo {
    /// Envío síncrono de un documento (§7.10).
    SendBillSync,
    /// Envío asíncrono de un lote (§7.8).
    SendBillAsync,
    /// Envío del set de pruebas de habilitación (§7.9).
    SendTestSetAsync,
    /// Estado de un documento por CUFE/CUDE o TrackId (§7.11).
    GetStatus,
    /// Estado de los documentos de un ZIP (§7.12).
    GetStatusZip,
    /// Rangos de numeración (§7.15).
    GetNumberingRange,
    /// Descarga del XML de un documento (§7.14).
    GetXmlByDocumentKey,
    /// Registro de un evento (`ApplicationResponse`) (§7.13).
    SendEventUpdateStatus,
}

impl Metodo {
    /// Todos los métodos.
    pub const TODOS: [Self; 8] = [
        Self::SendBillSync,
        Self::SendBillAsync,
        Self::SendTestSetAsync,
        Self::GetStatus,
        Self::GetStatusZip,
        Self::GetNumberingRange,
        Self::GetXmlByDocumentKey,
        Self::SendEventUpdateStatus,
    ];

    /// Nombre del método (elemento de `soap:Body`).
    #[must_use]
    pub const fn nombre(self) -> &'static str {
        match self {
            Self::SendBillSync => "SendBillSync",
            Self::SendBillAsync => "SendBillAsync",
            Self::SendTestSetAsync => "SendTestSetAsync",
            Self::GetStatus => "GetStatus",
            Self::GetStatusZip => "GetStatusZip",
            Self::GetNumberingRange => "GetNumberingRange",
            Self::GetXmlByDocumentKey => "GetXmlByDocumentKey",
            Self::SendEventUpdateStatus => "SendEventUpdateStatus",
        }
    }

    /// Método por nombre.
    #[must_use]
    pub fn desde_nombre(nombre: &str) -> Option<Self> {
        Self::TODOS.into_iter().find(|m| m.nombre() == nombre)
    }

    /// `wsa:Action` de la solicitud.
    #[must_use]
    pub fn accion(self) -> String {
        format!("{PREFIJO_ACCION}{}", self.nombre())
    }

    /// `wsa:Action` de la respuesta.
    #[must_use]
    pub fn accion_respuesta(self) -> String {
        format!("{PREFIJO_ACCION}{}Response", self.nombre())
    }

    /// `true` si el método entrega documentos (no es una consulta): no se
    /// puede reintentar a ciegas si pudo haber llegado.
    #[must_use]
    pub const fn es_envio(self) -> bool {
        matches!(
            self,
            Self::SendBillSync
                | Self::SendBillAsync
                | Self::SendTestSetAsync
                | Self::SendEventUpdateStatus
        )
    }

    /// Documentos admitidos en el ZIP del método (0 si no lleva ZIP).
    #[must_use]
    pub const fn max_documentos(self) -> usize {
        match self {
            Self::SendBillSync | Self::SendEventUpdateStatus => 1,
            Self::SendBillAsync | Self::SendTestSetAsync => MAX_DOCUMENTOS_LOTE,
            _ => 0,
        }
    }
}

impl std::fmt::Display for Metodo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.nombre())
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn acciones_como_el_anexo() {
        assert_eq!(
            Metodo::SendTestSetAsync.accion_respuesta(),
            "http://wcf.dian.colombia/IWcfDianCustomerServices/SendTestSetAsyncResponse"
        );
        for m in Metodo::TODOS {
            assert_eq!(Metodo::desde_nombre(m.nombre()), Some(m));
        }
        assert!(Metodo::SendBillSync.es_envio());
        assert!(!Metodo::GetStatus.es_envio());
        assert_eq!(Metodo::SendBillSync.max_documentos(), 1);
        assert_eq!(Metodo::SendTestSetAsync.max_documentos(), 50);
    }
}
