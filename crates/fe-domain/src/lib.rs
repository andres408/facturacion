//! `fe-domain`: tipos de dominio de la facturación electrónica DIAN (factura,
//! notas, tercero, líneas, impuestos, retenciones, medios de pago), catálogos
//! del anexo técnico 1.9 y cálculo de totales con `rust_decimal`.
//!
//! # Reglas de cálculo
//!
//! Fuente: Anexo técnico 1.9 (Caja de herramientas v2026-2, `docs/dian/caja/`).
//!
//! | Regla | Fórmula |
//! | --- | --- |
//! | FAV06 | `LineExtensionAmount = round(precio × cantidad − Σ descuentos + Σ cargos)`; `0` en muestras gratis |
//! | FAX07 | `TaxAmount = round(base × % / 100)` (ICA y ReteICA: `/ 1000`); nominal: `round(valor por unidad × cantidad)` |
//! | FAS02 | `TaxTotal/TaxAmount = Σ TaxSubtotal/TaxAmount`; un subtotal por tributo + tarifa |
//! | FAU02 | `LineExtensionAmount = Σ líneas` |
//! | FAU04 | `TaxExclusiveAmount = Σ` base del **primer** impuesto de cada línea, si es porcentual (ver abajo) |
//! | FAU06 | `TaxInclusiveAmount = LineExtensionAmount + Σ TaxTotal` |
//! | FAU08 / FAU10 | `AllowanceTotalAmount` / `ChargeTotalAmount` = Σ globales |
//! | FAU14 | `PayableAmount = TaxInclusive − AllowanceTotal + ChargeTotal + PayableRounding`, con `\|PayableRounding\| ≤ 2.00` |
//!
//! `round` es half-to-even a 2 decimales ([`redondear`]). Los anticipos
//! (`PrepaidAmount`, §11.9.2) y las retenciones (`WithholdingTaxTotal`,
//! §11.9.1) se informan pero **no** afectan `PayableAmount`.
//!
//! **FAV06 y `BaseQuantity`.** La descripción de FAV06 dice "Cantidad × Precio
//! Unidad", pero su XPath (PDF pág. 91-92 y 444) usa `PriceAmount ×
//! BaseQuantity`. Los ejemplos oficiales se contradicen:
//! - `Ejemplificacion Propina.xml`: `BaseQuantity` 1, cantidad 10, precio
//!   100000, `LineExtensionAmount` 1000000 (cuadra con la cantidad).
//! - `DebitNote impuestos salidables.xml`: `BaseQuantity` 10, cantidad 1,
//!   precio 12000, `LineExtensionAmount` 120000 (cuadra con `BaseQuantity`).
//!
//! El dominio modela precio unitario y cantidad, sin `BaseQuantity`, y el
//! generador UBL (Fase 2) **debe emitir `BaseQuantity = InvoicedQuantity`**,
//! que satisface ambas lecturas.
//!
//! **FAU04 y el orden de los impuestos.** El anexo trae dos XPath: la de la
//! pág. 85 suma `InvoiceLine/cac:TaxTotal[1]/cac:TaxSubtotal/cbc:TaxableAmount`
//! (solo el primer `TaxTotal` de cada línea) y la de la pág. 437, todos los
//! subtotales. Los ejemplos solo cuadran con `TaxTotal[1]`: una línea con IVA e
//! ICA (o ADV) aporta su base una vez, y en `Ejemplicacion Impuestos
//! Saludables.xml` (fuera de alcance) las líneas cuyo primer `TaxTotal` es
//! nominal no aportan (`TaxExclusiveAmount` 310000 = 160000 + 90000 + 60000).
//! Por eso [`calcular`] deja los impuestos de cada línea en orden canónico
//! (porcentuales de mayor a menor base, desempate por código de tributo, y los
//! nominales al final), FAU04 suma la base del primero si es porcentual, y la
//! Fase 2 **debe emitir los `TaxTotal` de línea en ese orden**.
//! [`validar_totales`] aplica la misma regla al orden declarado de un XML ajeno.
//! Advertencia: en ese mismo ejemplo la línea 3 trae primero ICL nominal (32)
//! y después ADV 25 % (36) con base 200000, que **no** aporta; con el orden
//! canónico sí aportaría (510000). Hoy no afecta porque el ICL nominal está
//! fuera de alcance; debe revisarse cuando se soporten ICL/IBUA/INPP.
//!
//! **Deserialización.** [`Documento`], [`Factura`], [`NotaCredito`] y
//! [`NotaDebito`] se recalculan al deserializar; [`Totales`] no implementa
//! `Deserialize`. Si el JSON trae totales y no coinciden con los recalculados,
//! se rechaza con [`ErrorDominio::TotalesNoCoinciden`].
//!
//! **Integridad.** Los tipos calculados ([`Documento`], [`Totales`],
//! [`TotalesLinea`], [`TotalTributo`], [`Subtotal`], [`Factura`],
//! [`NotaCredito`], [`NotaDebito`]) tienen campos privados, getters de solo
//! lectura y ningún método `&mut`: solo se obtienen con [`calcular`], los
//! `nueva()` o la deserialización, y no se pueden alterar después. Los valores
//! declarados de un XML ajeno van en [`DocumentoDeclarado`] (campos públicos),
//! que es lo que revisa [`validar_totales`].
//!
//! # Uso
//!
//! ```
//! use fe_domain::{calcular, validar_totales, Cuerpo, DocumentoDeclarado, Impuesto, Linea, Tarifa};
//! use fe_domain::catalogos::{Tributo, UnidadMedida};
//! use rust_decimal::Decimal;
//!
//! let cuerpo = Cuerpo {
//!     lineas: vec![Linea {
//!         descripcion: "Servicio".into(),
//!         cantidad: Decimal::ONE,
//!         unidad: UnidadMedida::UNIDAD,
//!         precio_unitario: Decimal::new(1_260_006, 2),
//!         descuentos_cargos: vec![],
//!         impuestos: vec![Impuesto {
//!             tributo: Tributo::Iva,
//!             tarifa: Tarifa::Porcentaje(Decimal::from(19)),
//!             base_gravable: None,
//!         }],
//!         muestra_gratis: None,
//!     }],
//!     ..Cuerpo::default()
//! };
//! let doc = calcular(cuerpo)?;
//! assert_eq!(doc.totales().impuestos()[0].valor(), Decimal::new(239_401, 2));
//! assert_eq!(doc.totales().total_a_pagar(), Decimal::new(1_499_407, 2));
//! assert!(validar_totales(&DocumentoDeclarado::from(&doc)).is_ok());
//! # Ok::<(), fe_domain::ErrorDominio>(())
//! ```
#![forbid(unsafe_code)]

mod calculo;
pub mod catalogos;
mod declarado;
mod documento;
mod error;
mod facturas;
mod fecha;
pub mod radian;
mod redondeo;
mod tercero;
mod validacion;

pub use calculo::{Documento, Subtotal, TotalTributo, Totales, TotalesLinea, calcular};
pub use declarado::{
    DocumentoDeclarado, SubtotalDeclarado, TotalTributoDeclarado, TotalesDeclarados,
    TotalesLineaDeclarados,
};
pub use documento::{
    Anticipo, ClaseDescuentoCargo, Cuerpo, DescuentoCargo, Impuesto, Linea, MedioPago,
    MuestraGratis, Retencion, Tarifa, ValorDescuentoCargo,
};
pub use error::{ErrorCatalogo, ErrorDominio, Ubicacion};
pub use facturas::{Cufe, Encabezado, Factura, NotaCredito, NotaDebito, ReferenciaFactura};
pub use fecha::{FechaHora, OFFSET_COLOMBIA};
pub use redondeo::{
    DECIMALES_MONTO, MAX_DECIMALES_ENTRADA, a_texto, formato_cufe, formato_monto, redondear,
};
pub use tercero::{Direccion, Identificacion, Tercero, calcular_dv, correo_valido, dominio_valido};
pub use validacion::{ErrorRegla, HOLGURA, HOLGURA_IVA, Regla, validar_totales};

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-domain");
        assert!(!VERSION.is_empty());
    }
}
