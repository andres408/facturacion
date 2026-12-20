//! Escritor PDF 1.4 mínimo y determinista.
//!
//! - Solo las fuentes estándar `Helvetica`, `Helvetica-Bold` y `Courier`
//!   (no se incrustan ni se analizan fuentes) con `WinAnsiEncoding`: el
//!   texto en español (tildes, ñ, ¿, ¡, °) se codifica como un byte; lo que
//!   no exista en WinAnsi se escribe como `?`.
//! - Gráficos: rectángulos rellenos (líneas de la tabla y módulos del QR).
//! - Sin compresión, sin fecha del host, sin identificadores aleatorios: el
//!   `/ID` del trailer es un SHA-256 del contenido y `/CreationDate` la pone
//!   el llamador (la fecha del documento). Los mismos datos dan los mismos
//!   bytes.
//!
//! Las coordenadas son `f32` en puntos tipográficos (no son dinero): aquí
//! se permite la aritmética de punto flotante.
#![allow(clippy::float_arithmetic)]

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};

/// Fuente estándar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fuente {
    /// Helvetica.
    Normal,
    /// Helvetica-Bold.
    Negrita,
    /// Courier (monoespaciada: ancho 0,6 × tamaño por carácter).
    Mono,
}

impl Fuente {
    const fn recurso(self) -> &'static str {
        match self {
            Self::Normal => "F1",
            Self::Negrita => "F2",
            Self::Mono => "F3",
        }
    }
}

/// Ancho de un carácter de Courier, en fracción del tamaño.
pub const ANCHO_MONO: f32 = 0.6;

/// Página en construcción (operadores de contenido).
#[derive(Debug, Default, Clone)]
pub struct Pagina {
    ops: String,
}

/// Número PDF con hasta 2 decimales, sin notación científica.
fn num(v: f32) -> String {
    let c = (v * 100.0).round();
    #[allow(clippy::cast_possible_truncation)]
    let c = c as i64;
    let signo = if c < 0 { "-" } else { "" };
    let a = c.unsigned_abs();
    let (e, d) = (a / 100, a % 100);
    if d == 0 {
        format!("{signo}{e}")
    } else if d % 10 == 0 {
        format!("{signo}{e}.{}", d / 10)
    } else {
        format!("{signo}{e}.{d:02}")
    }
}

/// Byte WinAnsi de un carácter (`None` si no existe).
fn winansi(c: char) -> Option<u8> {
    let u = u32::from(c);
    match u {
        0x20..=0x7E => u8::try_from(u).ok(),
        0xA0..=0xFF => u8::try_from(u).ok(),
        _ => Some(match c {
            '€' => 0x80,
            '‚' => 0x82,
            'ƒ' => 0x83,
            '„' => 0x84,
            '…' => 0x85,
            '†' => 0x86,
            '‡' => 0x87,
            'ˆ' => 0x88,
            '‰' => 0x89,
            'Š' => 0x8A,
            '‹' => 0x8B,
            'Œ' => 0x8C,
            'Ž' => 0x8E,
            '‘' => 0x91,
            '’' => 0x92,
            '“' => 0x93,
            '”' => 0x94,
            '•' => 0x95,
            '–' => 0x96,
            '—' => 0x97,
            '˜' => 0x98,
            '™' => 0x99,
            'š' => 0x9A,
            '›' => 0x9B,
            'œ' => 0x9C,
            'ž' => 0x9E,
            'Ÿ' => 0x9F,
            _ => return None,
        }),
    }
}

/// Cadena literal PDF en WinAnsi, solo con bytes ASCII imprimibles
/// (los demás como `\ooo`).
fn literal(t: &str) -> String {
    let mut s = String::with_capacity(t.len() + 2);
    s.push('(');
    for c in t.chars() {
        let c = if c.is_control() { ' ' } else { c };
        let b = winansi(c).unwrap_or(b'?');
        match b {
            b'(' | b')' | b'\\' => {
                s.push('\\');
                s.push(char::from(b));
            }
            0x20..=0x7E => s.push(char::from(b)),
            _ => {
                let _ = write!(s, "\\{b:03o}");
            }
        }
    }
    s.push(')');
    s
}

impl Pagina {
    /// Texto en (`x`, `y`) (origen abajo a la izquierda, en puntos).
    pub fn texto(&mut self, x: f32, y: f32, fuente: Fuente, tamano: f32, t: &str) {
        let _ = writeln!(
            self.ops,
            "BT /{} {} Tf {} {} Td {} Tj ET",
            fuente.recurso(),
            num(tamano),
            num(x),
            num(y),
            literal(t)
        );
    }

    /// Texto monoespaciado alineado a la derecha en `x_derecha`.
    pub fn texto_mono_derecha(&mut self, x_derecha: f32, y: f32, tamano: f32, t: &str) {
        #[allow(clippy::cast_precision_loss)]
        let ancho = t.chars().count() as f32 * ANCHO_MONO * tamano;
        self.texto(x_derecha - ancho, y, Fuente::Mono, tamano, t);
    }

    /// Rectángulo relleno en gris (`0` negro, `1` blanco).
    pub fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, gris: f32) {
        let _ = writeln!(
            self.ops,
            "{} g {} {} {} {} re f 0 g",
            num(gris),
            num(x),
            num(y),
            num(w),
            num(h)
        );
    }

    /// Línea horizontal fina.
    pub fn linea(&mut self, x: f32, y: f32, w: f32) {
        self.rect(x, y, w, 0.5, 0.0);
    }

    /// Código QR: `modulos` es la matriz (fila 0 arriba), `lado` el tamaño
    /// total en puntos sin zona de silencio, (`x`, `y`) la esquina inferior
    /// izquierda. Las corridas horizontales se dibujan como un rectángulo.
    pub fn qr(&mut self, x: f32, y: f32, lado: f32, ancho_modulos: usize, modulos: &[bool]) {
        if ancho_modulos == 0 {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let m = lado / ancho_modulos as f32;
        self.ops.push_str("0 g\n");
        for (fila, celdas) in modulos.chunks(ancho_modulos).enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let yy = y + lado - (fila as f32 + 1.0) * m;
            let mut col = 0;
            while col < celdas.len() {
                if celdas.get(col).copied().unwrap_or(false) {
                    let inicio = col;
                    while celdas.get(col).copied().unwrap_or(false) {
                        col += 1;
                    }
                    #[allow(clippy::cast_precision_loss)]
                    let _ = writeln!(
                        self.ops,
                        "{} {} {} {} re",
                        num(x + inicio as f32 * m),
                        num(yy),
                        num((col - inicio) as f32 * m),
                        num(m)
                    );
                } else {
                    col += 1;
                }
            }
        }
        self.ops.push_str("f\n");
    }
}

/// Metadatos del documento (`/Info`).
#[derive(Debug, Clone)]
pub struct Metadatos {
    /// `/Title`.
    pub titulo: String,
    /// `/CreationDate` y `/ModDate` en formato PDF (`D:AAAAMMDDHHmmSS-05'00'`).
    pub fecha: String,
}

/// Serializa las páginas (`ancho` × `alto` en puntos).
#[must_use]
pub fn serializar(paginas: &[Pagina], ancho: f32, alto: f32, meta: &Metadatos) -> Vec<u8> {
    // Objetos: 1 catálogo, 2 páginas, 3-5 fuentes, 6 info, luego por página
    // (página, contenido).
    let n = paginas.len();
    let mut objetos: Vec<String> = Vec::with_capacity(6 + 2 * n);
    objetos.push("<< /Type /Catalog /Pages 2 0 R >>".to_owned());
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 7 + 2 * i)).collect();
    objetos.push(format!(
        "<< /Type /Pages /Count {n} /Kids [{}] >>",
        kids.join(" ")
    ));
    for base in ["Helvetica", "Helvetica-Bold", "Courier"] {
        objetos.push(format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>"
        ));
    }
    objetos.push(format!(
        "<< /Title {} /Producer {} /Creator {} /CreationDate {} /ModDate {} >>",
        literal(&meta.titulo),
        literal(concat!("fe-pdf ", env!("CARGO_PKG_VERSION"))),
        literal("fe-pdf"),
        literal(&meta.fecha),
        literal(&meta.fecha)
    ));
    for (i, p) in paginas.iter().enumerate() {
        objetos.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
            num(ancho),
            num(alto),
            8 + 2 * i
        ));
        objetos.push(format!(
            "<< /Length {} >>\nstream\n{}endstream",
            p.ops.len(),
            p.ops
        ));
    }

    let mut out: Vec<u8> =
        Vec::with_capacity(objetos.iter().map(String::len).sum::<usize>() + 1024);
    // Cabecera con un comentario binario (recomendación de la norma).
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets = Vec::with_capacity(objetos.len());
    for (i, o) in objetos.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let id: String = Sha256::digest(&out)
        .iter()
        .take(16)
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let xref = out.len();
    let mut cola = format!("xref\n0 {}\n0000000000 65535 f \n", objetos.len() + 1);
    for o in offsets {
        let _ = writeln!(cola, "{o:010} 00000 n ");
    }
    let _ = write!(
        cola,
        "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R /ID [<{id}> <{id}>] >>\nstartxref\n{xref}\n%%EOF\n",
        objetos.len() + 1
    );
    out.extend_from_slice(cola.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeros() {
        assert_eq!(num(0.0), "0");
        assert_eq!(num(12.5), "12.5");
        assert_eq!(num(-3.25), "-3.25");
        assert_eq!(num(595.276), "595.28");
    }

    #[test]
    fn literales_winansi() {
        assert_eq!(literal("a(b)\\c"), "(a\\(b\\)\\\\c)");
        assert_eq!(literal("Ñandú"), "(\\321and\\372)");
        assert_eq!(literal("€ – 漢"), "(\\200 \\226 ?)");
        assert_eq!(literal("a\nb"), "(a b)");
    }

    #[test]
    fn determinista_y_bien_formado() {
        let mut p = Pagina::default();
        p.texto(10.0, 20.0, Fuente::Negrita, 12.0, "Hola");
        p.qr(
            0.0,
            0.0,
            21.0,
            3,
            &[true, false, true, true, true, false, false, false, true],
        );
        let m = Metadatos {
            titulo: "x".into(),
            fecha: "D:20261218103100-05'00'".into(),
        };
        let a = serializar(std::slice::from_ref(&p), 612.0, 792.0, &m);
        let b = serializar(&[p], 612.0, 792.0, &m);
        assert_eq!(a, b);
        let s = String::from_utf8_lossy(&a);
        assert!(s.starts_with("%PDF-1.4"));
        assert!(s.ends_with("%%EOF\n"));
        assert!(s.contains("/Count 1"));
        // Corridas del QR: fila 0 dos rectángulos, fila 1 uno, fila 2 uno.
        assert_eq!(s.matches(" re\n").count(), 4);
    }
}
