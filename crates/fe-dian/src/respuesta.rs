//! Respuestas tipadas de los métodos (anexo §7.8 a §7.15).

use secrecy::SecretString;

/// `StatusCode` (pág. 337-338).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodigoEstado {
    /// `00` (o `0`, pág. 340): procesado correctamente.
    Procesado,
    /// `66`: NSU no encontrado.
    NsuNoEncontrado,
    /// `90`: TrackId no encontrado.
    TrackIdNoEncontrado,
    /// En proceso de validación (`98` o `StatusCode` vacío; **no** está en
    /// el anexo, ver la documentación del crate).
    EnProceso,
    /// `99`: validaciones con errores en campos mandatorios.
    ConErrores,
    /// Otro código.
    Otro(String),
}

impl CodigoEstado {
    /// Interpreta el texto de `StatusCode`.
    #[must_use]
    pub fn desde_texto(t: &str) -> Self {
        match t.trim() {
            "00" | "0" => Self::Procesado,
            "66" => Self::NsuNoEncontrado,
            "90" => Self::TrackIdNoEncontrado,
            "98" | "" => Self::EnProceso,
            "99" => Self::ConErrores,
            otro => Self::Otro(otro.to_owned()),
        }
    }
}

/// Tipo de un mensaje de regla.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum TipoMensaje {
    /// `Rechazo`: el documento no es válido.
    Rechazo,
    /// `Notificación`: advertencia; no impide la validación.
    Notificacion,
    /// Sin tipo explícito (p. ej. "Regla: AA09 Valor del CUFE ...").
    SinTipo,
}

/// Un `ErrorMessage/string`: `Regla: <código>, <tipo>: <texto>`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MensajeRegla {
    /// Código de la regla (`FAD06`, `ZE02`, `90`...), si se reconoce.
    pub regla: Option<String>,
    /// Tipo.
    pub tipo: TipoMensaje,
    /// Texto completo tal como vino.
    pub texto: String,
}

impl MensajeRegla {
    /// Interpreta un mensaje.
    #[must_use]
    pub fn analizar(texto: &str) -> Self {
        let t = texto.trim();
        let Some(resto) = t.strip_prefix("Regla:").map(str::trim_start) else {
            return Self {
                regla: None,
                tipo: TipoMensaje::SinTipo,
                texto: t.to_owned(),
            };
        };
        let fin = resto
            .find(|c: char| c == ',' || c.is_whitespace())
            .unwrap_or(resto.len());
        let regla = resto
            .get(..fin)
            .filter(|r| !r.is_empty())
            .map(str::to_owned);
        let despues = resto
            .get(fin..)
            .unwrap_or_default()
            .trim_start_matches(',')
            .trim_start()
            .to_lowercase();
        let tipo = if despues.starts_with("rechazo") {
            TipoMensaje::Rechazo
        } else if despues.starts_with("notificación") || despues.starts_with("notificacion") {
            TipoMensaje::Notificacion
        } else {
            TipoMensaje::SinTipo
        };
        Self {
            regla,
            tipo,
            texto: t.to_owned(),
        }
    }
}

/// Respuesta de `SendBillSync`, `GetStatus`, `SendEventUpdateStatus` y de
/// cada `DianResponse` de `GetStatusZip`.
///
/// `Debug` no muestra el `ApplicationResponse` (solo su tamaño).
#[derive(Clone, PartialEq, Eq)]
pub struct RespuestaDian {
    /// `IsValid`.
    pub es_valido: bool,
    /// `StatusCode` interpretado.
    pub codigo: CodigoEstado,
    /// `StatusCode` tal como vino.
    pub codigo_texto: String,
    /// `StatusDescription`.
    pub descripcion: String,
    /// `StatusMessage`.
    pub mensaje: String,
    /// `ErrorMessage/string`.
    pub errores: Vec<MensajeRegla>,
    /// `XmlBase64Bytes` decodificado: el `ApplicationResponse` de la DIAN.
    pub application_response: Option<Vec<u8>>,
    /// `XmlDocumentKey`: CUFE/CUDE o TrackId.
    pub clave_documento: Option<String>,
    /// `XmlFileName`.
    pub nombre_archivo: Option<String>,
}

impl std::fmt::Debug for RespuestaDian {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RespuestaDian")
            .field("es_valido", &self.es_valido)
            .field("codigo", &self.codigo)
            .field("errores", &self.errores.len())
            .field(
                "application_response",
                &self.application_response.as_ref().map(Vec::len),
            )
            .field("clave_documento", &self.clave_documento)
            .finish_non_exhaustive()
    }
}

impl RespuestaDian {
    /// `true` si la DIAN validó el documento (`IsValid` y `00`).
    #[must_use]
    pub fn aceptado(&self) -> bool {
        self.es_valido && self.codigo == CodigoEstado::Procesado
    }

    /// Mensajes de rechazo.
    pub fn rechazos(&self) -> impl Iterator<Item = &MensajeRegla> {
        self.errores
            .iter()
            .filter(|m| m.tipo != TipoMensaje::Notificacion)
    }

    /// Códigos de las reglas de rechazo.
    #[must_use]
    pub fn reglas_rechazo(&self) -> Vec<String> {
        self.rechazos()
            .map(|m| m.regla.clone().unwrap_or_else(|| "?".to_owned()))
            .collect()
    }

    /// `true` si la DIAN lo rechazó por haberlo procesado antes (regla
    /// `90`, observada en habilitación; no está en el anexo).
    #[must_use]
    pub fn es_duplicado(&self) -> bool {
        self.rechazos().any(|m| m.regla.as_deref() == Some("90"))
    }

    /// `true` si un evento se rechazó por "Evento registrado previamente"
    /// (`LGC01`, pág. 598, o `LGC20`, pág. 600). Tras un envío incierto
    /// puede ser **nuestro propio** evento ya registrado: quien llama no lo
    /// da por rechazado sin conciliar con `GetStatus`.
    #[must_use]
    pub fn es_evento_previo(&self) -> bool {
        self.rechazos()
            .any(|m| matches!(m.regla.as_deref(), Some("LGC01" | "LGC20")))
    }
}

/// Un error de las validaciones iniciales de un lote
/// (`XmlParamsResponseTrackId`, pág. 328-329).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ErrorArchivoLote {
    /// `xmlFileName`.
    pub archivo: String,
    /// `processedMessage`.
    pub mensaje: String,
}

/// Respuesta de `SendBillAsync` y `SendTestSetAsync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RespuestaLote {
    /// `ZipKey` (TrackId del ZIP para `GetStatusZip`).
    pub zip_key: Option<String>,
    /// Errores de las validaciones iniciales.
    pub errores: Vec<ErrorArchivoLote>,
}

/// Estado de un ZIP (`GetStatusZip`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EstadoZip {
    /// Todavía en validación.
    Procesando,
    /// Resultado de cada documento.
    Terminado(Vec<RespuestaDian>),
}

/// Respuesta de `GetXmlByDocumentKey` (pág. 354-355).
#[derive(Clone, PartialEq, Eq)]
pub struct RespuestaXml {
    /// `Code` (`100`/`Ok`, `205`, `206`, `401`).
    pub codigo: String,
    /// `Message`.
    pub mensaje: String,
    /// `XmlBytesBase64` decodificado.
    pub xml: Option<Vec<u8>>,
}

impl std::fmt::Debug for RespuestaXml {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RespuestaXml")
            .field("codigo", &self.codigo)
            .field("xml", &self.xml.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// Un rango de `GetNumberingRange` (pág. 358-360). La clave técnica es un
/// secreto: `Debug` no la muestra.
pub struct RangoNumeracion {
    /// `ResolutionNumber`.
    pub resolucion: String,
    /// `ResolutionDate`.
    pub fecha_resolucion: String,
    /// `Prefix`.
    pub prefijo: String,
    /// `FromNumber`.
    pub desde: u64,
    /// `ToNumber`.
    pub hasta: u64,
    /// `ValidDateFrom`.
    pub vigencia_desde: String,
    /// `ValidDateTo`.
    pub vigencia_hasta: String,
    /// `TechnicalKey`.
    pub clave_tecnica_rango: Option<SecretString>,
}

impl std::fmt::Debug for RangoNumeracion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RangoNumeracion")
            .field("resolucion", &self.resolucion)
            .field("prefijo", &self.prefijo)
            .field("desde", &self.desde)
            .field("hasta", &self.hasta)
            .field("vigencia_desde", &self.vigencia_desde)
            .field("vigencia_hasta", &self.vigencia_hasta)
            .field(
                "clave_tecnica",
                &self.clave_tecnica_rango.as_ref().map(|_| "[REDACTADA]"),
            )
            .finish_non_exhaustive()
    }
}

/// Respuesta de `GetNumberingRange`.
#[derive(Debug)]
pub struct RespuestaNumeracion {
    /// `OperationCode` (`100` OK; `301`, `302`, `303`, `401`, `500`).
    pub codigo_operacion: String,
    /// `OperationDescription`.
    pub descripcion: String,
    /// Rangos.
    pub rangos: Vec<RangoNumeracion>,
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn mensajes_del_anexo() {
        // Pág. 345 (GetStatusZip), 336-337 (SendBillSync), 350-351 (eventos).
        let m = MensajeRegla::analizar(
            "Regla: FAJ40, Notificación: El contenido de este elemento no corresponde a un contenido valido",
        );
        assert_eq!(m.regla.as_deref(), Some("FAJ40"));
        assert_eq!(m.tipo, TipoMensaje::Notificacion);
        let m = MensajeRegla::analizar(
            "Regla: AC38b Documento fue enviado para el ambiente errado (producción o pruebas)",
        );
        assert_eq!(m.regla.as_deref(), Some("AC38b"));
        assert_eq!(m.tipo, TipoMensaje::SinTipo);
        let m = MensajeRegla::analizar(
            "Regla: FAD06, Rechazo: Valor del CUFE no está calculado correctamente.",
        );
        assert_eq!(m.regla.as_deref(), Some("FAD06"));
        assert_eq!(m.tipo, TipoMensaje::Rechazo);
        let m = MensajeRegla::analizar("texto libre");
        assert_eq!(m.regla, None);
    }

    #[test]
    fn codigos() {
        assert_eq!(CodigoEstado::desde_texto("0"), CodigoEstado::Procesado);
        assert_eq!(CodigoEstado::desde_texto(" 00 "), CodigoEstado::Procesado);
        assert_eq!(
            CodigoEstado::desde_texto("90"),
            CodigoEstado::TrackIdNoEncontrado
        );
        assert_eq!(CodigoEstado::desde_texto("99"), CodigoEstado::ConErrores);
        assert_eq!(
            CodigoEstado::desde_texto("7"),
            CodigoEstado::Otro("7".into())
        );
    }

    #[test]
    fn rango_no_muestra_la_clave() {
        let r = RangoNumeracion {
            resolucion: "1".into(),
            fecha_resolucion: String::new(),
            prefijo: "SETP".into(),
            desde: 1,
            hasta: 2,
            vigencia_desde: String::new(),
            vigencia_hasta: String::new(),
            clave_tecnica_rango: Some(SecretString::from("clave-super-secreta")),
        };
        let d = format!("{r:?}");
        assert!(
            !d.contains("clave-super-secreta") && d.contains("REDACTADA"),
            "{d}"
        );
    }
}
