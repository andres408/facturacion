//! Errores de dominio tipados. Ningún constructor ni cálculo de este crate
//! entra en pánico: todo lo inválido se devuelve como [`ErrorDominio`].
//!
//! Los mensajes no incluyen datos personales (nombres, direcciones ni números
//! de documento completos): solo campos, códigos y posiciones.

use rust_decimal::Decimal;
use thiserror::Error;

use crate::catalogos::Tributo;

/// Código que no pertenece a un catálogo DIAN.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("código '{codigo}' no válido en el catálogo {catalogo}")]
pub struct ErrorCatalogo {
    /// Nombre del catálogo (por ejemplo `"Tributo"`).
    pub catalogo: &'static str,
    /// Código recibido.
    pub codigo: String,
}

impl ErrorCatalogo {
    pub(crate) fn nuevo(catalogo: &'static str, codigo: &str) -> Self {
        // Se acota la longitud para no arrastrar entradas arbitrarias a logs.
        let codigo: String = codigo.chars().take(16).collect();
        Self { catalogo, codigo }
    }
}

/// Dónde ocurrió un error dentro del documento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ubicacion {
    /// Encabezado o totales del documento.
    Documento,
    /// Línea, numerada desde 1 (como `InvoiceLine/cbc:ID`).
    Linea(usize),
}

impl std::fmt::Display for Ubicacion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Documento => f.write_str("documento"),
            Self::Linea(n) => write!(f, "línea {n}"),
        }
    }
}

/// Violación de una regla de dominio.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErrorDominio {
    /// Código fuera de catálogo.
    #[error(transparent)]
    Catalogo(#[from] ErrorCatalogo),

    /// El documento no tiene líneas.
    #[error("el documento no tiene líneas")]
    SinLineas,

    /// La cantidad de una línea debe ser mayor que cero.
    #[error("{ubicacion}: la cantidad debe ser mayor que cero")]
    CantidadNoPositiva {
        /// Dónde.
        ubicacion: Ubicacion,
    },

    /// Un monto no puede ser negativo.
    #[error("{ubicacion}: el campo {campo} no puede ser negativo ({valor})")]
    MontoNegativo {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Campo (nombre UBL cuando existe).
        campo: &'static str,
        /// Valor recibido o calculado.
        valor: Decimal,
    },

    /// Un monto o cantidad excede lo que admite el anexo (15 enteros, 6 decimales).
    #[error("{ubicacion}: el campo {campo} excede 15 enteros o 6 decimales")]
    FueraDeRango {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Campo.
        campo: &'static str,
    },

    /// Desbordamiento aritmético durante el cálculo.
    #[error("{ubicacion}: desbordamiento al calcular {campo}")]
    Desbordamiento {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Campo que se calculaba.
        campo: &'static str,
    },

    /// Un descuento supera la base sobre la que se aplica.
    #[error("{ubicacion}: el descuento ({valor}) supera la base ({base})")]
    DescuentoMayorQueBase {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Valor del descuento.
        valor: Decimal,
        /// Base sobre la que se aplica.
        base: Decimal,
    },

    /// Porcentaje fuera de `0..=100`.
    #[error("{ubicacion}: porcentaje fuera de 0..=100 ({valor})")]
    PorcentajeFueraDeRango {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Porcentaje recibido.
        valor: Decimal,
    },

    /// Porcentaje de descuento/cargo con más de 2 decimales
    /// (`MultiplierFactorNumeric`, FAQ06 / FBE05 / CBE05: `p (0-2)`).
    #[error("{ubicacion}: el porcentaje de descuento o cargo admite máximo 2 decimales ({valor})")]
    PorcentajeDescuentoConDemasiadosDecimales {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Porcentaje recibido.
        valor: Decimal,
    },

    /// El código de descuento/cargo no corresponde a la clase (descuento `00`/`01`, cargo `02`/`03`).
    #[error("{ubicacion}: el código de descuento o cargo no corresponde a su clase")]
    CodigoDescuentoCargoIncoherente {
        /// Dónde.
        ubicacion: Ubicacion,
    },

    /// Tributo con fórmula especial aún no soportada (IBUA, ICUI, INPP, ICL nominal).
    #[error("{ubicacion}: el tributo {} no está soportado en esta versión", tributo.as_code())]
    TributoNoSoportado {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Tributo.
        tributo: Tributo,
    },

    /// Se usó una retención (05, 06, 07) como impuesto, o un impuesto como retención.
    #[error("{ubicacion}: el tributo {} no es válido en este grupo", tributo.as_code())]
    TributoEnGrupoIncorrecto {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Tributo.
        tributo: Tributo,
    },

    /// Un mismo tributo aparece dos veces en una línea.
    #[error("{ubicacion}: el tributo {} está repetido", tributo.as_code())]
    TributoRepetido {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Tributo.
        tributo: Tributo,
    },

    /// Tipo de tarifa incompatible con el tributo (por ejemplo INC bolsas porcentual).
    #[error("{ubicacion}: tipo de tarifa no válido para el tributo {}", tributo.as_code())]
    TarifaIncompatible {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Tributo.
        tributo: Tributo,
    },

    /// Número de identificación con caracteres no permitidos o longitud inválida.
    #[error("número de identificación inválido para el tipo {tipo}")]
    IdentificacionInvalida {
        /// Código del tipo de documento.
        tipo: &'static str,
    },

    /// Correo electrónico mal formado (el valor no se repite en el error:
    /// es dato personal).
    #[error("el correo electrónico (ElectronicMail) no es una dirección válida")]
    CorreoInvalido,

    /// El NIT requiere dígito de verificación.
    #[error("el NIT requiere dígito de verificación")]
    DvFaltante,

    /// Dígito de verificación incorrecto (algoritmo DIAN módulo 11).
    #[error("dígito de verificación incorrecto: se esperaba {esperado}")]
    DvIncorrecto {
        /// DV calculado.
        esperado: u8,
    },

    /// Lista obligatoria vacía (por ejemplo responsabilidades fiscales).
    #[error("el campo {campo} no puede estar vacío")]
    Vacio {
        /// Campo.
        campo: &'static str,
    },

    /// El municipio no pertenece al departamento indicado.
    #[error("el municipio {municipio} no pertenece al departamento {departamento}")]
    MunicipioFueraDeDepartamento {
        /// Código DANE del municipio.
        municipio: &'static str,
        /// Código del departamento.
        departamento: &'static str,
    },

    /// Municipio/departamento colombianos informados para un país distinto de CO, o al revés.
    #[error("la dirección no es coherente con el país {pais}")]
    DireccionIncoherente {
        /// Código del país.
        pais: &'static str,
    },

    /// La fecha no está en la zona horaria de Colombia (-05:00).
    #[error("la fecha debe tener desplazamiento -05:00")]
    ZonaHorariaInvalida,

    /// Fecha y hora recibida con fracción de segundo: el documento usa
    /// `HH:MM:SS-05:00` y no se trunca en silencio al deserializar.
    #[error("la fecha y hora no admite fracciones de segundo (formato HH:MM:SS-05:00)")]
    FraccionDeSegundo,

    /// CUFE con formato inválido (se esperan 96 caracteres hexadecimales).
    #[error("CUFE inválido: se esperan 96 caracteres hexadecimales")]
    CufeInvalido,

    /// Nota con `CustomizationID` 20/30 sin referencia a la factura.
    #[error("la nota con CustomizationID {customization} requiere referencia a una factura")]
    ReferenciaFaltante {
        /// `CustomizationID`.
        customization: &'static str,
    },

    /// Nota con `CustomizationID` 22/32 que trae referencia a factura.
    #[error("la nota con CustomizationID {customization} no debe referenciar una factura")]
    ReferenciaInesperada {
        /// `CustomizationID`.
        customization: &'static str,
    },

    /// Los totales recibidos no coinciden con los recalculados.
    #[error("los totales recibidos no coinciden con los recalculados")]
    TotalesNoCoinciden,

    /// `PayableRoundingAmount` fuera de ±2.00 (la XPath de FAU14 no lo suma,
    /// así que solo cabe dentro de la holgura).
    #[error("PayableRoundingAmount fuera de ±2.00 ({valor})")]
    RedondeoExcesivo {
        /// Valor recibido.
        valor: Decimal,
    },

    /// Tarifa con más decimales de los permitidos (ICA y ReteICA: 2, §13.2.2).
    #[error("{ubicacion}: la tarifa del tributo {} admite máximo 2 decimales", tributo.as_code())]
    TarifaConDemasiadosDecimales {
        /// Dónde.
        ubicacion: Ubicacion,
        /// Tributo.
        tributo: Tributo,
    },

    /// La forma de pago crédito exige fecha de vencimiento.
    #[error("la forma de pago crédito requiere fecha de vencimiento")]
    VencimientoFaltante,
}
