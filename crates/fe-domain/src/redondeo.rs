//! Redondeo y conversión a texto de montos.
//!
//! - Cálculo: `Decimal` exacto; se redondea **half-to-even** (NTC 3711, anexo
//!   §5.2.1) a 2 decimales en cada `LineExtensionAmount`, en cada `TaxAmount`
//!   de línea y en cada descuento o cargo calculado por porcentaje.
//! - Texto: una sola función ([`a_texto`]) que usan el XML ([`formato_monto`],
//!   half-even) y el CUFE ([`formato_cufe`], truncado, §11.2). Sobre un valor
//!   ya redondeado a 2 decimales ambas producen la misma cadena.

use rust_decimal::{Decimal, RoundingStrategy};

/// Decimales con que se informan los montos del documento.
pub const DECIMALES_MONTO: u32 = 2;

/// Máximo de decimales que admite el anexo en montos y cantidades (`p (0-6)`).
pub const MAX_DECIMALES_ENTRADA: u32 = 6;

/// Redondea a 2 decimales con la regla half-to-even (0.125 → 0.12; 0.135 → 0.14).
///
/// El resultado siempre tiene escala 2 (`1500000` → `1500000.00`), para que
/// los totales se serialicen de forma uniforme.
#[must_use]
pub fn redondear(valor: Decimal) -> Decimal {
    let mut v =
        valor.round_dp_with_strategy(DECIMALES_MONTO, RoundingStrategy::MidpointNearestEven);
    if v.is_zero() {
        // Evita "-0.00" (por ejemplo -0.004).
        v.set_sign_positive(true);
    }
    v.rescale(DECIMALES_MONTO);
    v
}

/// Convierte un monto a texto con exactamente `DECIMALES_MONTO` decimales,
/// sin separador de miles y con punto decimal, aplicando `estrategia`.
///
/// Es la única conversión de montos a texto del sistema.
#[must_use]
pub fn a_texto(valor: Decimal, estrategia: RoundingStrategy) -> String {
    let mut v = valor.round_dp_with_strategy(DECIMALES_MONTO, estrategia);
    if v.is_zero() {
        // Evita "-0.00".
        v = Decimal::ZERO;
    }
    v.rescale(DECIMALES_MONTO);
    v.to_string()
}

/// Monto para el XML: half-to-even a 2 decimales (`1234.5` → `"1234.50"`).
#[must_use]
pub fn formato_monto(valor: Decimal) -> String {
    a_texto(valor, RoundingStrategy::MidpointNearestEven)
}

/// Monto para la cadena del CUFE/CUDE: 2 decimales **truncados** (anexo §11.2).
#[must_use]
pub fn formato_cufe(valor: Decimal) -> String {
    a_texto(valor, RoundingStrategy::ToZero)
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::str::FromStr;

    fn d(s: &str) -> Decimal {
        Decimal::from_str(s).unwrap()
    }

    #[test]
    fn half_even_en_mitades_exactas() {
        assert_eq!(redondear(d("0.125")), d("0.12"));
        assert_eq!(redondear(d("0.135")), d("0.14"));
        assert_eq!(redondear(d("0.145")), d("0.14"));
        assert_eq!(redondear(d("0.155")), d("0.16"));
        assert_eq!(redondear(d("2.5")), d("2.5"));
        assert_eq!(redondear(d("-0.125")), d("-0.12"));
        assert_eq!(redondear(d("-0.135")), d("-0.14"));
    }

    #[test]
    fn redondear_sin_cero_negativo() {
        assert_eq!(redondear(d("-0.004")).to_string(), "0.00");
        assert!(!redondear(d("-0.004")).is_sign_negative());
    }

    #[test]
    fn redondear_fija_escala_dos() {
        assert_eq!(redondear(d("1500000")).to_string(), "1500000.00");
        assert_eq!(redondear(d("0.1")).to_string(), "0.10");
        assert_eq!(redondear(d("2394.0114")).to_string(), "2394.01");
    }

    #[test]
    fn half_even_fuera_de_la_mitad() {
        assert_eq!(redondear(d("0.1251")), d("0.13"));
        assert_eq!(redondear(d("0.1349")), d("0.13"));
        assert_eq!(redondear(d("2394.0114")), d("2394.01"));
        assert_eq!(redondear(d("1.005")), d("1.00"));
        assert_eq!(redondear(d("1.015")), d("1.02"));
    }

    #[test]
    fn formato_monto_dos_decimales() {
        assert_eq!(formato_monto(d("1234.5")), "1234.50");
        assert_eq!(formato_monto(d("0")), "0.00");
        assert_eq!(formato_monto(d("0.125")), "0.12");
        assert_eq!(formato_monto(d("0.135")), "0.14");
        assert_eq!(formato_monto(d("-0.001")), "0.00");
        assert_eq!(formato_monto(d("1785000")), "1785000.00");
    }

    #[test]
    fn formato_cufe_trunca() {
        assert_eq!(formato_cufe(d("0.129")), "0.12");
        assert_eq!(formato_cufe(d("0.135")), "0.13");
        assert_eq!(formato_cufe(d("1234.5")), "1234.50");
        assert_eq!(formato_cufe(d("-0.009")), "0.00");
    }

    /// Vector del anexo 1.9, §11.2 (PDF pág. 657): ValFac, ValImp1 (IVA) y ValTot.
    #[test]
    fn formato_cufe_vector_del_anexo() {
        assert_eq!(formato_cufe(d("1500000")), "1500000.00");
        assert_eq!(formato_cufe(d("285000")), "285000.00");
        assert_eq!(formato_cufe(d("1785000")), "1785000.00");
        assert_eq!(formato_cufe(d("1500000.00")), "1500000.00");
    }

    #[test]
    fn xml_y_cufe_coinciden_en_valores_redondeados() {
        for s in [
            "0",
            "0.1",
            "12600.06",
            "2394.01",
            "15024.07",
            "999999999999999.99",
        ] {
            let v = redondear(d(s));
            assert_eq!(formato_monto(v), formato_cufe(v), "{s}");
        }
    }
}
