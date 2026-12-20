//! Utilidades de prueba (feature `pruebas`; nunca en producción).
//!
//! [`leer_qr`] reconstruye el QR **dibujado** en la primera página de un PDF
//! de este crate (los rectángulos `re` del bloque del QR), lo rasteriza y lo
//! decodifica con `rqrr`, un decodificador independiente del generador
//! (`qrcode`). Así se prueba el dibujo del PDF, no solo la matriz.
//! [`textos`] devuelve las cadenas de texto del PDF decodificadas de
//! WinAnsi (la extracción con `pdftotext` la hace el paso `pdf` del CI).
#![allow(clippy::float_arithmetic)]

/// Contenido del primer QR de la primera página, si se puede decodificar.
#[must_use]
pub fn leer_qr(pdf: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(pdf);
    let inicio = s.find("stream\n")?;
    let fin = inicio + s.get(inicio..)?.find("endstream")?;
    let contenido = s.get(inicio..fin)?;
    // El bloque del QR: "0 g" + líneas "x y w h re" + "f".
    let mut rects: Vec<(f32, f32, f32, f32)> = Vec::new();
    let mut dentro = false;
    for l in contenido.lines() {
        if l == "0 g" {
            dentro = true;
            continue;
        }
        if dentro {
            if l == "f" {
                break;
            }
            let p: Vec<f32> = l
                .strip_suffix(" re")?
                .split(' ')
                .filter_map(|x| x.parse().ok())
                .collect();
            if let [x, y, w, h] = p.as_slice() {
                rects.push((*x, *y, *w, *h));
            }
        }
    }
    let m = rects.iter().map(|r| r.3).fold(f32::MAX, f32::min);
    let x0 = rects.iter().map(|r| r.0).fold(f32::MAX, f32::min);
    let y1 = rects.iter().map(|r| r.1 + r.3).fold(f32::MIN, f32::max);
    let x1 = rects.iter().map(|r| r.0 + r.2).fold(f32::MIN, f32::max);
    if rects.is_empty() || m <= 0.0 {
        return None;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let modulos = ((x1 - x0) / m).round() as usize;
    let escala = 4usize;
    let silencio = 4usize;
    let lado = (modulos + 2 * silencio) * escala;
    let mut img = vec![255u8; lado * lado];
    for (x, y, w, h) in rects {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let (c0, f0, nc, nf) = (
            ((x - x0) / m).round() as usize,
            ((y1 - (y + h)) / m).round() as usize,
            (w / m).round() as usize,
            (h / m).round() as usize,
        );
        for f in f0..f0 + nf {
            for c in c0..c0 + nc {
                for dy in 0..escala {
                    for dx in 0..escala {
                        let px = (c + silencio) * escala + dx;
                        let py = (f + silencio) * escala + dy;
                        if let Some(v) = img.get_mut(py * lado + px) {
                            *v = 0;
                        }
                    }
                }
            }
        }
    }
    let mut prep = rqrr::PreparedImage::prepare_from_greyscale(lado, lado, |x, y| {
        img.get(y * lado + x).copied().unwrap_or(255)
    });
    let grids = prep.detect_grids();
    grids.first()?.decode().ok().map(|(_, t)| t)
}

fn desde_winansi(b: u8) -> char {
    match b {
        0x80 => '€',
        0x96 => '–',
        0x97 => '—',
        0x95 => '•',
        _ => char::from(b),
    }
}

/// Cadenas de texto (`(...) Tj`) del PDF, decodificadas.
#[must_use]
pub fn textos(pdf: &[u8]) -> Vec<String> {
    let s = String::from_utf8_lossy(pdf);
    let mut v = Vec::new();
    for l in s.lines() {
        let Some(a) = l.find(" Td (") else { continue };
        let Some(b) = l.rfind(") Tj") else { continue };
        let Some(lit) = l.get(a + 5..b) else { continue };
        let mut t = String::new();
        let mut it = lit.bytes().peekable();
        while let Some(c) = it.next() {
            if c == b'\\' {
                let mut oct = String::new();
                while oct.len() < 3 && it.peek().is_some_and(u8::is_ascii_digit) {
                    oct.push(char::from(it.next().unwrap_or(b'0')));
                }
                if oct.is_empty() {
                    if let Some(x) = it.next() {
                        t.push(char::from(x));
                    }
                } else if let Ok(x) = u8::from_str_radix(&oct, 8) {
                    t.push(desde_winansi(x));
                }
            } else {
                t.push(char::from(c));
            }
        }
        v.push(t);
    }
    v
}
