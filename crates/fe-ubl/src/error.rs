//! Errores de `fe-ubl`.
//!
//! Ningún mensaje incluye datos personales, el XML ni secretos: solo nombres
//! de campos, códigos y, en la verificación, el CUFE (que es público).

use fe_crypto::ErrorCrypto;

/// Error al generar un documento UBL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorUbl {
    /// Un texto trae caracteres que XML 1.0 no admite (controles distintos
    /// de tabulador, salto de línea y retorno de carro, U+FFFE, U+FFFF).
    #[error("el elemento {elemento} trae caracteres no permitidos en XML 1.0")]
    CaracterInvalido {
        /// Elemento UBL (`cbc:Description`, ...).
        elemento: &'static str,
    },
    /// Un campo obligatorio del contexto o del documento está vacío o es inválido.
    #[error("campo {campo} vacío o inválido")]
    CampoInvalido {
        /// Campo.
        campo: &'static str,
    },
    /// El emisor no está identificado con NIT (FAJ25: `@schemeName` debe ser 31).
    #[error("el emisor debe identificarse con NIT (schemeName 31)")]
    EmisorSinNit,
    /// La factura necesita la numeración autorizada en el contexto.
    #[error("falta la numeración autorizada (InvoiceControl) para la factura")]
    NumeracionFaltante,
    /// `cbc:ID` no tiene el prefijo autorizado o el consecutivo está fuera del
    /// rango (FAD05).
    #[error("el número del documento no corresponde al prefijo o al rango autorizado")]
    FueraDeRango,
    /// La fecha de emisión está fuera de la vigencia de la resolución.
    #[error("la fecha de emisión está fuera de la vigencia de la numeración")]
    FueraDeVigencia,
    /// Nota sin referencia (22 / 32) sin `InvoicePeriod` (CAE01 / DAE01).
    #[error("la nota {customization} exige el periodo de facturación (InvoicePeriod)")]
    PeriodoFaltante {
        /// `CustomizationID`.
        customization: &'static str,
    },
    /// Moneda distinta de COP: falta modelar `PaymentExchangeRate` (FAR).
    #[error("moneda {moneda} no soportada todavía (solo COP)")]
    MonedaNoSoportada {
        /// Código ISO 4217.
        moneda: &'static str,
    },
    /// El documento trae un grupo que el esquema UBL de ese tipo no admite
    /// (por ejemplo `WithholdingTaxTotal` o `PrepaidPayment` en una nota crédito).
    #[error("{tipo} no admite {grupo} en el esquema UBL 2.1")]
    NoRepresentable {
        /// `CreditNote` o `DebitNote`.
        tipo: &'static str,
        /// Grupo UBL.
        grupo: &'static str,
    },
    /// Desbordamiento al calcular un valor informativo (`BaseAmount`).
    #[error("desbordamiento al calcular {campo}")]
    Desbordamiento {
        /// Campo.
        campo: &'static str,
    },
    /// Error del cálculo del CUFE/CUDE o del `SoftwareSecurityCode`.
    #[error(transparent)]
    Crypto(#[from] ErrorCrypto),
    /// Error del escritor XML (no ocurre al escribir en memoria).
    #[error("error del escritor XML")]
    Escritura,
}

/// Error al leer un XML.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorLectura {
    /// `<!DOCTYPE>` presente: se rechaza para evitar XXE y bombas de entidades.
    #[error("DOCTYPE no permitido")]
    Doctype,
    /// Referencia a una entidad que no es una de las 5 predefinidas.
    #[error("entidad no permitida")]
    Entidad,
    /// XML mal formado.
    #[error("XML mal formado: {0}")]
    MalFormado(String),
    /// Anidamiento mayor que [`crate::leer::Limites::max_profundidad`].
    #[error("anidamiento excesivo")]
    Profundidad,
    /// Entrada mayor que [`crate::leer::Limites::max_bytes`].
    #[error("XML de más de {maximo} bytes")]
    Tamano {
        /// Límite aplicado.
        maximo: usize,
    },
    /// Más elementos que [`crate::leer::Limites::max_nodos`].
    #[error("XML con más de {maximo} elementos")]
    DemasiadosNodos {
        /// Límite aplicado.
        maximo: usize,
    },
    /// Documento vacío o sin elemento raíz.
    #[error("documento sin elemento raíz")]
    SinRaiz,
}

/// Error al verificar el CUFE/CUDE de un XML.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorVerificacion {
    /// No se pudo leer el XML.
    #[error(transparent)]
    Lectura(#[from] ErrorLectura),
    /// La raíz no es `Invoice`, `CreditNote` ni `DebitNote`.
    #[error("raíz no soportada")]
    RaizDesconocida,
    /// Falta un elemento de la cadena del CUFE.
    #[error("falta {campo} en el XML")]
    CampoFaltante {
        /// XPath simplificado.
        campo: &'static str,
    },
    /// Un elemento de la cadena no tiene el formato esperado.
    #[error("{campo} con formato inválido")]
    CampoInvalido {
        /// XPath simplificado.
        campo: &'static str,
    },
    /// `cbc:UUID/@schemeID` distinto de `cbc:ProfileExecutionID` (FAD07).
    #[error("UUID/@schemeID no coincide con ProfileExecutionID")]
    AmbienteInconsistente,
    /// `cbc:UUID/@schemeName` no corresponde al secreto usado (CUFE con clave
    /// técnica, CUDE con PIN).
    #[error("UUID/@schemeName {declarado} no corresponde a {esperado}")]
    EsquemaInconsistente {
        /// Esperado (`CUFE-SHA384` o `CUDE-SHA384`).
        esperado: &'static str,
        /// Declarado en el XML.
        declarado: String,
    },
    /// El CUFE recalculado desde el XML no coincide con `cbc:UUID`.
    #[error("CUFE/CUDE no coincide: XML {declarado}, recalculado {calculado}")]
    NoCoincide {
        /// `cbc:UUID`.
        declarado: String,
        /// Recalculado.
        calculado: String,
    },
    /// Error del cálculo.
    #[error(transparent)]
    Crypto(#[from] ErrorCrypto),
}
