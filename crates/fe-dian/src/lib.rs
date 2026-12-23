//! `fe-dian`: cliente SOAP 1.2 de los servicios web de validación previa de
//! la DIAN (anexo técnico 1.9, §7, pág. 321-372), empaquetado ZIP + Base64,
//! nombres de archivo, reintentos con backoff, circuit breaker y un
//! servidor DIAN simulado (feature `simulador`).
//!
//! # Métodos (anexo §7.1, pág. 321)
//!
//! `wsa:Action` = `http://wcf.dian.colombia/IWcfDianCustomerServices/<Método>`
//! (las respuestas traen `<Método>Response`; pág. 327-358). Todos van en un
//! sobre SOAP 1.2 *document/literal* con WS-Security (pág. 323-324,
//! [`fe_crypto::wss`]).
//!
//! | Método | Parámetros (`wcf:`) | Respuesta | Página |
//! | --- | --- | --- | --- |
//! | `SendBillSync` | `fileName`, `contentFile` (ZIP en Base64, 1 UBL) | `IsValid`, `StatusCode`, `StatusDescription`, `StatusMessage`, `ErrorMessage/string*`, `XmlBase64Bytes` (ApplicationResponse), `XmlDocumentKey`, `XmlFileName` | 334-338 |
//! | `SendBillAsync` | `fileName`, `contentFile` (máx. 50 UBL) | `ErrorMessageList/XmlParamsResponseTrackId*` (`processedMessage`, `xmlFileName`), `ZipKey` | 325-329 |
//! | `SendTestSetAsync` | `fileName`, `contentFile`, `testSetId` (36) | igual que `SendBillAsync` | 329-334 |
//! | `GetStatus` | `trackId` (CUFE/CUDE o TrackId) | igual que `SendBillSync` | 339-343 |
//! | `GetStatusZip` | `trackId` (ZipKey) | `DianResponse*` (cada uno como `SendBillSync`) | 343-347 |
//! | `GetNumberingRange` | `accountCode`, `accountCodeT`, `softwareCode` | `OperationCode`, `OperationDescription`, `ResponseList/NumberRangeResponse*` (`ResolutionNumber`, `ResolutionDate`, `Prefix`, `FromNumber`, `ToNumber`, `ValidDateFrom`, `ValidDateTo`, `TechnicalKey`) | 356-360 |
//! | `GetXmlByDocumentKey` | `trackId` | `Code`, `Message`, `XmlBytesBase64` | 353-355 |
//! | `SendEventUpdateStatus` | `contentFile` (1 ApplicationResponse) | igual que `SendBillSync` | 348-352 |
//!
//! `StatusCode` (pág. 337-338, 341-342): `00` procesado correctamente (el
//! ejemplo de `GetStatus`, pág. 340, trae `0`), `66` NSU no encontrado,
//! `90` TrackId no encontrado, `99` validaciones con errores en campos
//! mandatorios. Cada `ErrorMessage/string` tiene la forma
//! `Regla: <código>, <Rechazo|Notificación>: <texto>` ([`MensajeRegla`]).
//! Códigos de `GetXmlByDocumentKey`: `100` OK, `205` no encontrado, `206`,
//! `401` (pág. 355). Códigos de `GetNumberingRange`: `100`, `301`, `302`,
//! `303`, `401`, `500` (pág. 359-360).
//!
//! **No están en el anexo** (supuestos a confirmar en habilitación):
//! - el estado "en proceso" de `GetStatusZip` (se toma `StatusCode` `98`, o
//!   un `StatusCode` vacío sin `XmlDocumentKey`);
//! - la regla `90` "Documento procesado anteriormente" para un documento
//!   ya validado (se reconoce con [`RespuestaDian::es_duplicado`]).
//!
//! # Endpoints
//!
//! El anexo no publica las URL: "la URL del Web Service estará expuesta en
//! el catálogo de participantes (habilitación ó producción)" (§15.5,
//! pág. 710). Ni la caja de herramientas trae el WSDL. Se usan las de los
//! requisitos del proyecto ([`URL_HABILITACION`], [`URL_PRODUCCION`]),
//! que deben confirmarse en el catálogo antes del primer envío.
//! `SendTestSetAsync` solo existe en habilitación (pág. 330) y
//! `GetNumberingRange` solo en producción según el anexo (pág. 356: en
//! habilitación el catálogo entrega el rango y la clave técnica).
//!
//! # Límites
//!
//! - XML de cada documento: 500 KB (regla ZA01, pág. 632).
//! - ZIP: 50 MB (`contentFile`, pág. 327, 331, 336); `fileName` hasta 100
//!   caracteres (pág. 327).
//! - Documentos por ZIP: 1 en `SendBillSync` (pág. 334) y
//!   `SendEventUpdateStatus` (pág. 348), hasta 50 en `SendBillAsync`
//!   (pág. 325-326 y 305: "inferior a 51"); `SendTestSetAsync` admite "uno
//!   o todos" los del set (pág. 330), se limita igual a 50.
//! - Límite propio: el sobre firmado no puede pasar de 10 MiB (el
//!   canonicalizador de `fe-crypto` lo limita), así que el ZIP en Base64 se
//!   limita a [`MAX_ZIP_BYTES`] (~7 MiB), muy por encima de un lote de 50
//!   documentos típicos.
//!
//! # Nombres de archivo (§6.5.7 y §6.5.8, pág. 303-305)
//!
//! Ver [`nombres`]: `fv`/`nc`/`nd`/`ar`/`ad` + NIT sin DV a 10 dígitos +
//! código `ppp` (`000` software propio) + año `aa` + consecutivo de 8
//! dígitos hexadecimales, por tipo de archivo y reiniciado cada 1 de enero;
//! el ZIP usa `z` con su propio consecutivo de paquetes.
//!
//! # Resiliencia e idempotencia
//!
//! - Concurrencia limitada con un semáforo ([`ConfigCliente::concurrencia`]).
//! - Reintentos con backoff exponencial y jitter ([`PoliticaReintentos`])
//!   **solo** ante errores transitorios (conexión, timeout, 5xx sin SOAP
//!   Fault). Un rechazo (`99`), un SOAP Fault o un 4xx nunca se reintentan.
//! - Consultas (`GetStatus`, `GetStatusZip`, `GetNumberingRange`,
//!   `GetXmlByDocumentKey`) se reintentan siempre que el error sea
//!   transitorio. Los **envíos** solo se reintentan sin más si la conexión
//!   no llegó a establecerse; si el envío pudo haber llegado (timeout,
//!   5xx), primero se consulta `GetStatus` por cada CUFE/CUDE y solo se
//!   reenvía si la DIAN no conoce ninguno ([`ErrorDian::EnvioRecibidoSinRespuesta`]).
//! - Circuit breaker ([`CircuitBreaker`]) ante errores transitorios
//!   seguidos.
//!
//! # Seguridad
//!
//! - TLS con `rustls` y **solo** las anclas configuradas
//!   ([`ConfigCliente::anclas_tls`]): nunca el almacén del sistema.
//! - El ambiente del destino (`1` producción, `2` habilitación) debe
//!   coincidir con `cbc:ProfileExecutionID` de cada documento.
//! - Logs (`tracing`): solo método, CUFE, NIT emisor, estado y código.
//!   Nunca XML, sobres, Base64, PIN, clave técnica, TestSetId ni tokens.
//! - Secretos (SoftwareID, PIN, TestSetId, clave técnica) solo desde
//!   archivos de secretos o Vault KV ([`secretos`]), en `SecretString`.
#![forbid(unsafe_code)]

mod anexo;
mod cliente;
mod documento;
mod error;
pub mod nombres;
pub mod proveedor;
mod resiliencia;
mod respuesta;
pub mod secretos;
#[cfg(feature = "simulador")]
pub mod simulador;
mod soap;
pub mod tls;
pub mod zip;

pub use anexo::{
    MAX_DOCUMENTOS_LOTE, MAX_NOMBRE_ARCHIVO, MAX_XML_BYTES, MAX_ZIP_ANEXO, MAX_ZIP_BYTES, Metodo,
    PREFIJO_ACCION, URL_HABILITACION, URL_PRODUCCION,
};
pub use cliente::{ClienteDian, ConfigCliente, Destino};
pub use documento::{ClaseDocumento, DocumentoFirmado};
pub use error::{ErrorDian, ErrorTransporte};
pub use fe_crypto::Ambiente;
pub use resiliencia::{
    CircuitBreaker, ConfigCircuito, EstadoCircuito, Permiso, PoliticaReintentos,
};
pub use respuesta::{
    CodigoEstado, ErrorArchivoLote, EstadoZip, MensajeRegla, RangoNumeracion, RespuestaDian,
    RespuestaLote, RespuestaNumeracion, RespuestaXml, TipoMensaje,
};
pub use soap::{Respuesta, analizar_respuesta, cuerpo_solicitud};

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-dian");
        assert!(!VERSION.is_empty());
    }
}
