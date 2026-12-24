//! Tipos del modelo persistido.

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::error::ErrorStore;

/// Clase de documento (columna `clase`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaseDocumento {
    /// Factura electrónica de venta.
    Factura,
    /// Nota crédito.
    NotaCredito,
    /// Nota débito.
    NotaDebito,
}

impl ClaseDocumento {
    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Factura => "factura",
            Self::NotaCredito => "nota_credito",
            Self::NotaDebito => "nota_debito",
        }
    }

    /// Todas las clases.
    pub const TODAS: [Self; 3] = [Self::Factura, Self::NotaCredito, Self::NotaDebito];

    pub(crate) fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        Self::TODAS
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or(ErrorStore::DatoInvalido("clase"))
    }
}

impl std::fmt::Display for ClaseDocumento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado del documento. Transiciones (las mismas que impone el trigger
/// `documentos_controlar_cambio`):
///
/// ```text
/// borrador -> firmado -> enviado -> aceptado | rechazado | incierto
///                                   incierto -> enviado | aceptado | rechazado
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoDocumento {
    /// Creado, sin firmar.
    Borrador,
    /// Firmado y guardado; en el outbox para enviar.
    Firmado,
    /// Enviado a la DIAN, sin respuesta definitiva.
    Enviado,
    /// Validado por la DIAN (`00`).
    Aceptado,
    /// Rechazado por la DIAN.
    Rechazado,
    /// No se sabe si llegó (timeout, 5xx): hay que reconciliar con `GetStatus`.
    Incierto,
}

impl EstadoDocumento {
    /// Todos los estados.
    pub const TODOS: [Self; 6] = [
        Self::Borrador,
        Self::Firmado,
        Self::Enviado,
        Self::Aceptado,
        Self::Rechazado,
        Self::Incierto,
    ];

    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Borrador => "borrador",
            Self::Firmado => "firmado",
            Self::Enviado => "enviado",
            Self::Aceptado => "aceptado",
            Self::Rechazado => "rechazado",
            Self::Incierto => "incierto",
        }
    }

    /// ¿Se permite pasar de `self` a `a`?
    #[must_use]
    pub const fn puede_pasar_a(self, a: Self) -> bool {
        matches!(
            (self, a),
            (Self::Borrador, Self::Firmado)
                | (Self::Firmado, Self::Enviado)
                | (
                    Self::Enviado,
                    Self::Aceptado | Self::Rechazado | Self::Incierto
                )
                | (
                    Self::Incierto,
                    Self::Enviado | Self::Aceptado | Self::Rechazado
                )
        )
    }

    /// `true` si es definitivo (aceptado o rechazado).
    #[must_use]
    pub const fn es_final(self) -> bool {
        matches!(self, Self::Aceptado | Self::Rechazado)
    }

    pub(crate) fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        Self::TODOS
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or(ErrorStore::DatoInvalido("estado"))
    }
}

impl std::fmt::Display for EstadoDocumento {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tipo de artefacto guardado en el almacén.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoArtefacto {
    /// XML UBL firmado.
    XmlFirmado,
    /// `ApplicationResponse` de la DIAN (parte B).
    ApplicationResponse,
    /// `AttachedDocument` para el adquirente (parte B).
    AttachedDocument,
    /// Representación gráfica (parte B).
    Pdf,
    /// ZIP enviado a la DIAN (parte B).
    ZipEnvio,
    /// Representación gráfica de la factura de talonario expedida en
    /// contingencia (sin validación de la DIAN; Fase 6B).
    PdfContingencia,
}

impl TipoArtefacto {
    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XmlFirmado => "xml_firmado",
            Self::ApplicationResponse => "application_response",
            Self::AttachedDocument => "attached_document",
            Self::Pdf => "pdf",
            Self::ZipEnvio => "zip_envio",
            Self::PdfContingencia => "pdf_contingencia",
        }
    }
}

/// Evento del outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventoOutbox {
    /// Enviar el documento firmado a la DIAN (`SendBillSync`).
    EnviarDian,
    /// Consultar el estado (`GetStatus`) de un documento incierto.
    ConsultarEstado,
    /// Entregar el AttachedDocument y el PDF al adquirente.
    EntregarAdquirente,
    /// Emitir la aceptación tácita (`034`) de una factura propia.
    AceptacionTacita,
    /// Transmitir un evento RADIAN (`SendEventUpdateStatus`) y reconciliarlo.
    EnviarEvento,
    /// Confirmar con la DIAN (`GetStatus`) un documento recibido.
    ValidarRecibido,
    /// Entregar al adquirente la representación gráfica (PDF) de la factura
    /// de talonario expedida en contingencia, antes de la validación.
    EntregarContingencia,
}

impl EventoOutbox {
    /// Valor de la columna.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnviarDian => "enviar_dian",
            Self::ConsultarEstado => "consultar_estado",
            Self::EntregarAdquirente => "entregar_adquirente",
            Self::AceptacionTacita => "aceptacion_tacita",
            Self::EnviarEvento => "enviar_evento",
            Self::ValidarRecibido => "validar_recibido",
            Self::EntregarContingencia => "entregar_contingencia",
        }
    }

    /// Todos los eventos.
    pub const TODOS: [Self; 7] = [
        Self::EnviarDian,
        Self::ConsultarEstado,
        Self::EntregarAdquirente,
        Self::AceptacionTacita,
        Self::EnviarEvento,
        Self::ValidarRecibido,
        Self::EntregarContingencia,
    ];

    pub(crate) fn desde_bd(s: &str) -> Result<Self, ErrorStore> {
        Self::TODOS
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or(ErrorStore::DatoInvalido("evento"))
    }
}

/// Emisor registrado.
#[derive(Debug, Clone)]
pub struct Emisor {
    /// Identificador.
    pub id: Uuid,
    /// NIT sin DV.
    pub nit: String,
    /// Datos del RUT del emisor (JSON de [`fe_domain::Tercero`]).
    pub datos: serde_json::Value,
    /// `1` producción, `2` pruebas.
    pub ambiente: i16,
    /// Referencia del SoftwareID y el PIN en Vault / archivos de secretos.
    pub secretos_ref: String,
    /// Activo.
    pub activo: bool,
}

/// Alta de emisor (operación administrativa: `fe_api`/`fe_worker` no pueden).
#[derive(Debug, Clone)]
pub struct NuevoEmisor {
    /// NIT sin DV.
    pub nit: String,
    /// Datos del RUT (JSON de [`fe_domain::Tercero`]).
    pub datos: serde_json::Value,
    /// `1` producción, `2` pruebas.
    pub ambiente: i16,
    /// Referencia del SoftwareID y el PIN.
    pub secretos_ref: String,
}

/// Alta de rango (operación administrativa).
#[derive(Debug, Clone)]
pub struct NuevoRango {
    /// Emisor.
    pub emisor_id: Uuid,
    /// Clase.
    pub clase: ClaseDocumento,
    /// Prefijo (0 a 4 caracteres `A-Z0-9`).
    pub prefijo: String,
    /// Número de resolución (obligatorio en facturas).
    pub resolucion: Option<String>,
    /// Primer consecutivo autorizado.
    pub desde: i64,
    /// Último consecutivo autorizado.
    pub hasta: i64,
    /// Inicio de vigencia.
    pub vigencia_desde: Date,
    /// Fin de vigencia.
    pub vigencia_hasta: Date,
    /// Referencia de la clave técnica (obligatoria en facturas, salvo en
    /// los rangos de contingencia, que no tienen).
    pub clave_tecnica_ref: Option<String>,
    /// Rango de contingencia (facturas tipo 03; anexo §11.4.1 nota 1, pág.
    /// 662): con resolución y **sin** clave técnica.
    pub contingencia: bool,
}

/// Número asignado dentro de una emisión.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumeroAsignado {
    /// Rango usado.
    pub rango_id: Uuid,
    /// Prefijo.
    pub prefijo: String,
    /// Consecutivo.
    pub consecutivo: i64,
    /// `prefijo + consecutivo` (`cbc:ID`).
    pub numero: String,
    /// Resolución (facturas).
    pub resolucion: Option<String>,
    /// Desde.
    pub desde: i64,
    /// Hasta.
    pub hasta: i64,
    /// Inicio de vigencia.
    pub vigencia_desde: Date,
    /// Fin de vigencia.
    pub vigencia_hasta: Date,
    /// Referencia de la clave técnica.
    pub clave_tecnica_ref: Option<String>,
}

/// Factura que una nota puede referenciar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacturaReferenciable {
    /// Identificador.
    pub id: Uuid,
    /// Número.
    pub numero: String,
    /// CUFE / CUDE.
    pub cufe: String,
    /// Tipo (`InvoiceTypeCode`).
    pub tipo_documento: String,
    /// Instante de emisión.
    pub emitido_en: OffsetDateTime,
    /// Estado.
    pub estado: EstadoDocumento,
    /// HMAC de la identificación de su adquirente (para exigir que la nota
    /// sea para el mismo adquirente).
    pub adquirente_huella: Vec<u8>,
}

/// Documento a insertar.
#[derive(Debug, Clone)]
pub struct NuevoDocumento {
    /// Identificador (generado por el llamador).
    pub id: Uuid,
    /// Clase.
    pub clase: ClaseDocumento,
    /// Tipo de documento (`01`, `91`, `92`...).
    pub tipo_documento: String,
    /// Número asignado por [`crate::EmisionEnCurso::asignar_numero`].
    pub numero: NumeroAsignado,
    /// CUFE / CUDE verificado.
    pub cufe: String,
    /// Estado inicial (`borrador` o `firmado`).
    pub estado: EstadoDocumento,
    /// `IssueDate` + `IssueTime`.
    pub emitido_en: OffsetDateTime,
    /// Moneda.
    pub moneda: String,
    /// `LineExtensionAmount`.
    pub valor_bruto: Decimal,
    /// `TaxExclusiveAmount`.
    pub base_imponible: Decimal,
    /// Σ `TaxTotal`.
    pub valor_impuestos: Decimal,
    /// `PayableAmount`.
    pub valor_total: Decimal,
    /// Adquirente (ver [`crate::EmisionEnCurso::guardar_adquirente`]).
    pub adquirente_id: Uuid,
    /// Factura referenciada (notas).
    pub referencia_id: Option<Uuid>,
}

/// Documento guardado (sin PII).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentoGuardado {
    /// Identificador.
    pub id: Uuid,
    /// Emisor.
    pub emisor_id: Uuid,
    /// Clase.
    pub clase: ClaseDocumento,
    /// Tipo.
    pub tipo_documento: String,
    /// Número.
    pub numero: String,
    /// Prefijo.
    pub prefijo: String,
    /// Consecutivo.
    pub consecutivo: i64,
    /// CUFE / CUDE.
    pub cufe: String,
    /// Estado.
    pub estado: EstadoDocumento,
    /// Emisión.
    pub emitido_en: OffsetDateTime,
    /// Moneda.
    pub moneda: String,
    /// `LineExtensionAmount`.
    pub valor_bruto: Decimal,
    /// `TaxExclusiveAmount`.
    pub base_imponible: Decimal,
    /// Σ impuestos.
    pub valor_impuestos: Decimal,
    /// `PayableAmount`.
    pub valor_total: Decimal,
    /// Factura referenciada.
    pub referencia_id: Option<Uuid>,
    /// Último código DIAN.
    pub codigo_dian: Option<String>,
    /// Creación.
    pub creado_en: OffsetDateTime,
    /// Última actualización.
    pub actualizado_en: OffsetDateTime,
}

/// Artefacto a registrar.
#[derive(Debug, Clone)]
pub struct NuevoArtefacto {
    /// Documento.
    pub documento_id: Uuid,
    /// Tipo.
    pub tipo: TipoArtefacto,
    /// Llave del objeto en el almacén.
    pub llave_objeto: String,
    /// SHA-256 del contenido.
    pub sha256: [u8; 32],
    /// Tamaño en bytes.
    pub tamano: i64,
    /// `Content-Type`.
    pub tipo_contenido: String,
}

/// Artefacto registrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artefacto {
    /// Llave del objeto.
    pub llave_objeto: String,
    /// SHA-256.
    pub sha256: Vec<u8>,
    /// Tamaño.
    pub tamano: i64,
    /// `Content-Type`.
    pub tipo_contenido: String,
    /// Los bytes siguen en la base (`artefactos.contenido`): pendiente de
    /// subir al almacén, o subido sin liberar (`FE_WORKER_LIBERAR_XML=0`).
    pub en_base: bool,
    /// Ya está en el almacén (`subido_en` no nulo).
    pub subido: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transiciones() {
        use EstadoDocumento::*;
        assert!(Borrador.puede_pasar_a(Firmado));
        assert!(Firmado.puede_pasar_a(Enviado));
        assert!(Enviado.puede_pasar_a(Aceptado));
        assert!(Enviado.puede_pasar_a(Incierto));
        assert!(Incierto.puede_pasar_a(Rechazado));
        assert!(!Firmado.puede_pasar_a(Aceptado));
        assert!(!Aceptado.puede_pasar_a(Rechazado));
        assert!(!Rechazado.puede_pasar_a(Enviado));
        for e in EstadoDocumento::TODOS {
            assert!(!e.puede_pasar_a(e), "{e} -> {e}");
            assert_eq!(EstadoDocumento::desde_bd(e.as_str()).ok(), Some(e));
        }
    }

    #[test]
    fn clases_ida_y_vuelta() {
        for c in ClaseDocumento::TODAS {
            assert_eq!(ClaseDocumento::desde_bd(c.as_str()).ok(), Some(c));
        }
        assert!(ClaseDocumento::desde_bd("otra").is_err());
    }
}
