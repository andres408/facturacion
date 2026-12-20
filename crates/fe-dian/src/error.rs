//! Errores del cliente. Ningún mensaje incluye XML, sobres, Base64,
//! secretos ni datos personales.

use fe_crypto::{Ambiente, ErrorFirma};

use crate::anexo::Metodo;
use crate::respuesta::RespuestaDian;
use crate::zip::ErrorZip;

/// Error de transporte (HTTP/TLS/red).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ErrorTransporte {
    /// No se pudo establecer la conexión (DNS, TCP, TLS): la solicitud no
    /// salió.
    #[error("no se pudo conectar con el servicio")]
    Conexion,
    /// Tiempo agotado después de enviar: la solicitud pudo haber llegado.
    #[error("tiempo de espera agotado")]
    Timeout,
    /// Estado HTTP de error sin SOAP Fault.
    #[error("el servicio respondió con estado HTTP {estado}")]
    Http {
        /// Estado HTTP.
        estado: u16,
    },
    /// Error al enviar o leer el cuerpo.
    #[error("error de red al enviar o recibir")]
    Cuerpo,
}

impl ErrorTransporte {
    /// `true` si es transitorio (conexión, timeout, 5xx).
    #[must_use]
    pub const fn es_transitorio(self) -> bool {
        match self {
            Self::Conexion | Self::Timeout | Self::Cuerpo => true,
            Self::Http { estado } => estado >= 500,
        }
    }

    /// `true` si la solicitud seguro no llegó al servidor.
    #[must_use]
    pub const fn no_enviado(self) -> bool {
        matches!(self, Self::Conexion)
    }

    /// Código corto para logs y métricas.
    #[must_use]
    pub fn codigo(self) -> String {
        match self {
            Self::Conexion => "conexion".to_owned(),
            Self::Timeout => "timeout".to_owned(),
            Self::Http { estado } => format!("http-{estado}"),
            Self::Cuerpo => "cuerpo".to_owned(),
        }
    }
}

/// Error del cliente DIAN.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorDian {
    /// Configuración inválida.
    #[error("configuración inválida: {0}")]
    Configuracion(&'static str),
    /// El documento es de un ambiente y el destino de otro.
    #[error(
        "ambiente inconsistente: documento con ProfileExecutionID {} y destino {}",
        documento.as_code(),
        destino.as_code()
    )]
    AmbienteInconsistente {
        /// `ProfileExecutionID` del documento.
        documento: Ambiente,
        /// Ambiente del destino.
        destino: Ambiente,
    },
    /// El método no existe en el ambiente del destino.
    #[error("el método {metodo} no está disponible en este ambiente")]
    MetodoNoDisponible {
        /// Método.
        metodo: Metodo,
    },
    /// Documento inválido para enviar.
    #[error("documento inválido: {0}")]
    Documento(&'static str),
    /// Se excedió un límite (documentos por ZIP, tamaño).
    #[error("límite excedido: {0}")]
    Limite(&'static str),
    /// Error del ZIP.
    #[error(transparent)]
    Zip(#[from] ErrorZip),
    /// Error al firmar el sobre.
    #[error("firma del sobre: {0}")]
    Firma(#[from] ErrorFirma),
    /// Error de transporte después de agotar los reintentos.
    #[error("{metodo}: {error} (intentos: {intentos})")]
    Transporte {
        /// Método.
        metodo: Metodo,
        /// Último error.
        error: ErrorTransporte,
        /// Intentos hechos.
        intentos: u32,
    },
    /// SOAP Fault (no se reintenta).
    #[error("SOAP Fault {codigo}: {razon}")]
    SoapFault {
        /// `soap:Code/soap:Value` (y subcódigo si lo hay).
        codigo: String,
        /// `soap:Reason/soap:Text` (texto del servidor, recortado).
        razon: String,
    },
    /// Documento rechazado (`StatusCode` 99 o `IsValid` falso), con la
    /// respuesta completa (reglas y `ApplicationResponse`).
    #[error(
        "documento rechazado (StatusCode {}): {}",
        .0.codigo_texto,
        .0.reglas_rechazo().join(", ")
    )]
    Rechazado(Box<RespuestaDian>),
    /// El documento o el lote siguen en validación.
    #[error("documento en proceso de validación")]
    Procesando,
    /// La DIAN no conoce el TrackId/CUFE (`StatusCode` 90 o 66).
    #[error("TrackId no encontrado (StatusCode {codigo})")]
    NoEncontrado {
        /// `StatusCode`.
        codigo: String,
    },
    /// El envío pudo llegar (timeout o 5xx) y `GetStatus` confirma que la
    /// DIAN recibió estos documentos: **no** se reenvía. Consulte su estado
    /// con `GetStatus`.
    #[error("{metodo}: la DIAN recibió {} documento(s) pero no hubo respuesta; consultar con GetStatus", recibidos.len())]
    EnvioRecibidoSinRespuesta {
        /// Método.
        metodo: Metodo,
        /// CUFE/CUDE de los documentos que la DIAN ya conoce.
        recibidos: Vec<String>,
    },
    /// El envío pudo llegar (timeout o 5xx después de enviar) y no se
    /// reenvió. Lotes asíncronos: siempre en este caso (la DIAN los encola
    /// y `GetStatus` puede dar 90 un rato). El llamador reconcilia
    /// consultando `GetStatus` por CUFE durante minutos.
    #[error(
        "{metodo}: no se sabe si el envío llegó ({error}); no se reenvió: reconciliar con GetStatus por CUFE"
    )]
    EnvioIncierto {
        /// Método.
        metodo: Metodo,
        /// Error del envío.
        error: ErrorTransporte,
    },
    /// Circuit breaker abierto: no se intentó la llamada.
    #[error("circuito abierto: demasiados errores seguidos del servicio")]
    CircuitoAbierto,
    /// Respuesta SOAP inválida o inesperada.
    #[error("respuesta inválida: {0}")]
    Respuesta(&'static str),
    /// Falló una tarea del pool bloqueante.
    #[error("tarea interrumpida")]
    Tarea,
}

impl ErrorDian {
    /// Código corto para logs y métricas (sin datos).
    #[must_use]
    pub fn codigo(&self) -> String {
        match self {
            Self::Configuracion(_) => "configuracion".into(),
            Self::AmbienteInconsistente { .. } => "ambiente".into(),
            Self::MetodoNoDisponible { .. } => "metodo-no-disponible".into(),
            Self::Documento(_) => "documento".into(),
            Self::Limite(_) => "limite".into(),
            Self::Zip(_) => "zip".into(),
            Self::Firma(_) => "firma".into(),
            Self::Transporte { error, .. } => error.codigo(),
            Self::SoapFault { .. } => "soap-fault".into(),
            Self::Rechazado(r) => format!("rechazado-{}", r.codigo_texto),
            Self::Procesando => "procesando".into(),
            Self::NoEncontrado { codigo } => format!("no-encontrado-{codigo}"),
            Self::EnvioRecibidoSinRespuesta { .. } => "recibido-sin-respuesta".into(),
            Self::EnvioIncierto { .. } => "envio-incierto".into(),
            Self::CircuitoAbierto => "circuito-abierto".into(),
            Self::Respuesta(_) => "respuesta".into(),
            Self::Tarea => "tarea".into(),
        }
    }
}
