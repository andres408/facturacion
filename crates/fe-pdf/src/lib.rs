//! `fe-pdf`: representación gráfica (PDF) de la factura y de las notas con
//! código QR, generada **fuera del camino crítico** (el worker la arma
//! después de que la DIAN valida el documento).
//!
//! # Qué exige el anexo técnico 1.9
//!
//! - §11.7 (pág. 673-676): código QR en la representación gráfica, en
//!   **todas las páginas**, de al menos 2 cm, con (pág. 673-675, en el
//!   orden del ejemplo de la pág. 675, una por línea): `NumFac`, `FecFac`,
//!   `HorFac`, `NitFac`, `DocAdq`, `ValFac`, `ValIva`, `ValOtroIm`,
//!   `ValTolFac` (montos con punto decimal, 2 decimales, sin separador de
//!   miles), `CUFE`/`CUDE` y la URL de `sts:QRCode` (§11.7.1, pág. 677:
//!   `https://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey=`
//!   en habilitación, `https://catalogo-vpfe.dian.gov.co/...` en
//!   producción). Todo sale de los XPath que indica la tabla.
//! - §11.7 (pág. 676): el diseño es libre; la representación es "una
//!   imagen" del XML, que es el que tiene valor legal.
//! - §5.8 (pág. 20): todo lo que muestre la representación debe estar en
//!   el XML. Por eso los datos salen solo del UBL firmado ([`datos`]) y de
//!   la respuesta de validación de la DIAN.
//!
//! Contenido: emisor y adquirente (razón social, NIT y DV, responsabilidades,
//! dirección, contacto), título, número, prefijo y resolución de
//! numeración (rango y vigencia), fecha y hora de emisión, vencimiento,
//! forma de pago, factura referenciada (notas), líneas, impuestos,
//! retenciones y totales, CUFE/CUDE, QR, notas, leyenda de validación de la
//! DIAN, leyenda del software (`sts:ProviderID` y `sts:SoftwareID`, ambos
//! del XML: §5.8 no permite mostrar lo que no está en él) y, en
//! habilitación, la advertencia de que no tiene validez fiscal.
//!
//! Las celdas de las tablas **nunca recortan**: un valor más ancho que su
//! columna continúa en el renglón siguiente (no se pierden dígitos).
//!
//! # Decisión: escritor PDF propio en vez de `printpdf` o `typst`
//!
//! - `printpdf` 0.14 trae unos 98 crates (`allsorts`, `lopdf`, `flate2`,
//!   ...) y genera un `/ID` aleatorio en el trailer y nombres aleatorios de
//!   recursos (`random_character_string_32`), así que los mismos datos no
//!   dan los mismos bytes sin parchearlo.
//! - `typst` es un compilador completo (cientos de crates, fuentes
//!   incrustadas): demasiada superficie para pintar una tabla.
//! - El PDF que se necesita es pequeño y fijo: texto con las fuentes
//!   estándar (sin incrustar ni analizar fuentes), rectángulos y el QR como
//!   vectores. [`pdf`] lo escribe en ~300 líneas auditables, sin
//!   dependencias más allá de `qrcode` (sin features: solo la matriz) y
//!   `sha2`, y con salida determinista: sin fecha del host (la de creación
//!   es la de emisión del documento), sin identificadores aleatorios.
//!
//! # Determinismo
//!
//! [`representacion`] es una función pura: mismo XML, misma respuesta y
//! mismas opciones dan los mismos bytes. El worker puede regenerarlo tras
//! un reinicio y el almacén WORM lo acepta (mismo contenido, misma llave).
//!
//! # Logs
//!
//! Este crate no registra nada (el PDF trae datos personales del
//! adquirente).
#![forbid(unsafe_code)]
// Coordenadas en puntos (f32): no es dinero. Los montos se toman del XML
// como texto y se formatean con `rust_decimal`.
#![allow(clippy::float_arithmetic)]

pub mod datos;
pub mod pdf;
#[cfg(feature = "pruebas")]
pub mod pruebas;

use datos::{Datos, Parte, Tributo};
use pdf::{ANCHO_MONO, Fuente, Metadatos, Pagina};

/// Nombre del crate, util para diagnosticos y metadatos de version.
pub const NOMBRE: &str = env!("CARGO_PKG_NAME");

/// Version del crate tomada de `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `Content-Type` del PDF.
pub const TIPO_CONTENIDO: &str = "application/pdf";

/// Error al generar la representación.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorPdf {
    /// El XML no es una factura o nota legible, o le falta un campo.
    #[error("XML inválido para la representación gráfica: {0}")]
    Xml(&'static str),
    /// No se pudo generar el QR.
    #[error("no se pudo generar el código QR")]
    Qr,
}

// Carta (Letter), en puntos.
const ANCHO: f32 = 612.0;
const ALTO: f32 = 792.0;
const MARGEN: f32 = 36.0;
/// Lado del QR: 128 pt = 4,5 cm (mínimo 2 cm, pág. 676). El contenido de
/// §11.7 ronda los 430 bytes (versión 15 con corrección M, 77 módulos):
/// así cada módulo mide ~0,6 mm y se lee con un teléfono o a 150 ppp.
pub const LADO_QR: f32 = 128.0;
const TAM_MONO: f32 = 7.0;
const INTERLINEA: f32 = 9.0;
const PIE: f32 = 40.0;

/// Caracteres que caben en `ancho` puntos con Courier de `tam`.
fn cabe(ancho: f32, tam: f32) -> usize {
    let n = (ancho / (ANCHO_MONO * tam)).floor();
    if n <= 0.0 {
        0
    } else {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = n as usize;
        n
    }
}

/// Parte `t` en líneas de hasta `ancho` caracteres (por palabras; corta las
/// palabras más largas que la línea).
fn envolver(t: &str, ancho: usize) -> Vec<String> {
    let ancho = ancho.max(1);
    let mut lineas = Vec::new();
    let mut actual = String::new();
    for palabra in t.split_whitespace() {
        let mut p: Vec<char> = palabra.chars().collect();
        while p.len() > ancho {
            if !actual.is_empty() {
                lineas.push(std::mem::take(&mut actual));
            }
            let resto = p.split_off(ancho);
            lineas.push(p.into_iter().collect());
            p = resto;
        }
        let p: String = p.into_iter().collect();
        let largo = actual.chars().count();
        if largo == 0 {
            actual = p;
        } else if largo + 1 + p.chars().count() <= ancho {
            actual.push(' ');
            actual.push_str(&p);
        } else {
            lineas.push(std::mem::replace(&mut actual, p));
        }
    }
    if !actual.is_empty() || lineas.is_empty() {
        lineas.push(actual);
    }
    lineas
}

/// Celda de ancho fijo **sin recortar**: rellena hasta `ancho`, alineada a
/// la izquierda o a la derecha. Un texto más largo se debe partir antes
/// con [`trozos`] (lo hace [`fila`]).
fn celda(t: &str, ancho: usize, derecha: bool) -> String {
    let n = t.chars().count();
    let relleno = " ".repeat(ancho.saturating_sub(n));
    if derecha {
        format!("{relleno}{t}")
    } else {
        format!("{t}{relleno}")
    }
}

/// Marca de continuación de un valor partido en varios renglones: va al
/// inicio de cada renglón que sigue (así un monto largo partido en dos no
/// se lee como dos valores). Existe en WinAnsi (0xBB).
pub const CONTINUACION: char = '»';

/// Parte `t` en trozos de hasta `ancho` caracteres sin perder ninguno (los
/// montos y cantidades no tienen espacios: se cortan en bloques). Los
/// renglones de continuación empiezan con [`CONTINUACION`].
fn trozos(t: &str, ancho: usize) -> Vec<String> {
    let ancho = ancho.max(2);
    let c: Vec<char> = t.chars().collect();
    if c.len() <= ancho {
        return vec![c.into_iter().collect()];
    }
    let (primero, resto) = c.split_at(ancho);
    let mut v = vec![primero.iter().collect::<String>()];
    v.extend(resto.chunks(ancho - 1).map(|x| {
        let mut s = String::with_capacity(ancho + 1);
        s.push(CONTINUACION);
        s.extend(x);
        s
    }));
    v
}

/// Columna de una tabla: renglones ya partidos, ancho y alineación.
struct Columna {
    renglones: Vec<String>,
    ancho: usize,
    derecha: bool,
}

impl Columna {
    /// Texto corrido (se envuelve por palabras).
    fn texto(t: &str, ancho: usize) -> Self {
        Self {
            renglones: envolver(t, ancho),
            ancho,
            derecha: false,
        }
    }

    /// Valor que no se envuelve por palabras (número, código): trozos.
    fn valor(t: &str, ancho: usize, derecha: bool) -> Self {
        Self {
            renglones: trozos(t, ancho),
            ancho,
            derecha,
        }
    }
}

/// Renglones de una fila: tantos como la columna más alta; nada se recorta.
fn fila(columnas: &[Columna]) -> Vec<String> {
    let alto = columnas
        .iter()
        .map(|c| c.renglones.len())
        .max()
        .unwrap_or(1);
    (0..alto)
        .map(|i| {
            columnas
                .iter()
                .map(|c| {
                    celda(
                        c.renglones.get(i).map_or("", String::as_str),
                        c.ancho,
                        c.derecha,
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
                .trim_end()
                .to_owned()
        })
        .collect()
}

/// Matriz del QR (fila 0 arriba) y su ancho en módulos, con nivel de
/// corrección M.
///
/// # Errors
/// [`ErrorPdf::Qr`] si el contenido no cabe en un QR.
pub fn matriz_qr(contenido: &str) -> Result<(usize, Vec<bool>), ErrorPdf> {
    let qr = qrcode::QrCode::with_error_correction_level(contenido, qrcode::EcLevel::M)
        .map_err(|_| ErrorPdf::Qr)?;
    let ancho = qr.width();
    let m = qr
        .to_colors()
        .into_iter()
        .map(|c| c == qrcode::Color::Dark)
        .collect();
    Ok((ancho, m))
}

struct Lienzo<'a> {
    d: &'a Datos,
    qr: (usize, Vec<bool>),
    paginas: Vec<Pagina>,
    y: f32,
}

impl Lienzo<'_> {
    fn pagina(&mut self) -> &mut Pagina {
        if self.paginas.is_empty() {
            self.paginas.push(Pagina::default());
        }
        let i = self.paginas.len() - 1;
        &mut self.paginas[i]
    }

    /// Encabezado de cada página: QR arriba a la derecha (en todas, pág.
    /// 676), título y número.
    fn nueva_pagina(&mut self) {
        self.paginas.push(Pagina::default());
        let (ancho_qr, modulos) = (self.qr.0, self.qr.1.clone());
        let d = self.d;
        let x_qr = ANCHO - MARGEN - LADO_QR;
        let y_qr = ALTO - MARGEN - LADO_QR;
        let p = self.pagina();
        p.qr(x_qr, y_qr, LADO_QR, ancho_qr, &modulos);
        p.texto(
            x_qr,
            y_qr - 9.0,
            Fuente::Normal,
            6.0,
            "Consulte este documento",
        );
        p.texto(
            x_qr,
            y_qr - 16.0,
            Fuente::Normal,
            6.0,
            "en la DIAN con el QR",
        );
        self.y = ALTO - MARGEN - 12.0;
        if self.paginas.len() == 1 {
            self.encabezado_emisor();
        }
        let titulo = d.titulo.clone();
        self.renglon(Fuente::Negrita, 11.0, &titulo, 14.0);
        let numero = format!("No. {}", d.numero);
        self.renglon(Fuente::Negrita, 11.0, &numero, 14.0);
        // Que el contenido empiece debajo del QR.
        self.y = self.y.min(y_qr - 24.0);
    }

    fn encabezado_emisor(&mut self) {
        let e = self.d.emisor.clone();
        let ancho = cabe(ANCHO - 2.0 * MARGEN - LADO_QR - 12.0, 7.0);
        for l in envolver(&e.razon_social, 60) {
            self.renglon(Fuente::Negrita, 12.0, &l, 14.0);
        }
        if let Some(c) = &e.nombre_comercial {
            self.renglon(Fuente::Normal, 8.0, c, 10.0);
        }
        let mut lineas = vec![identificacion(&e)];
        if !e.responsabilidades.is_empty() {
            lineas.push(format!(
                "Responsabilidades fiscales: {}  Tributo: {}",
                e.responsabilidades, e.tributo
            ));
        }
        if !e.direccion.is_empty() {
            lineas.push(e.direccion.clone());
        }
        let contacto = [e.telefono.clone(), e.correo.clone()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("  ");
        if !contacto.is_empty() {
            lineas.push(contacto);
        }
        for l in lineas {
            for x in envolver(&l, ancho) {
                self.renglon(Fuente::Normal, 8.0, &x, 10.0);
            }
        }
        self.y -= 6.0;
    }

    /// Asegura espacio para `alto` puntos; si no hay, página nueva.
    fn espacio(&mut self, alto: f32) {
        if self.paginas.is_empty() || self.y - alto < MARGEN + PIE {
            self.nueva_pagina();
        }
    }

    fn renglon(&mut self, f: Fuente, tam: f32, t: &str, salto: f32) {
        let y = self.y - tam;
        self.pagina().texto(MARGEN, y, f, tam, t);
        self.y -= salto;
    }

    /// Párrafo envuelto (texto normal).
    fn parrafo(&mut self, t: &str) {
        for l in envolver(t, cabe(ANCHO - 2.0 * MARGEN, 7.5)) {
            self.espacio(INTERLINEA + 2.0);
            self.renglon(Fuente::Normal, 7.5, &l, INTERLINEA + 1.0);
        }
    }

    fn mono(&mut self, t: &str) {
        self.espacio(INTERLINEA);
        self.renglon(Fuente::Mono, TAM_MONO, t, INTERLINEA);
    }

    fn seccion(&mut self, t: &str) {
        self.espacio(3.0 * INTERLINEA);
        self.y -= 4.0;
        self.renglon(Fuente::Negrita, 8.5, t, 10.0);
        let y = self.y + 1.0;
        self.pagina().linea(MARGEN, y, ANCHO - 2.0 * MARGEN);
        self.y -= 3.0;
    }

    fn par(&mut self, etiqueta: &str, valor: &str) {
        if valor.is_empty() {
            return;
        }
        self.parrafo(&format!("{etiqueta}: {valor}"));
    }
}

fn identificacion(p: &Parte) -> String {
    let tipo = match p.tipo_documento.as_str() {
        "31" => "NIT",
        "13" => "C.C.",
        "22" => "C.E.",
        "41" => "Pasaporte",
        "42" => "Doc. extranjero",
        "11" => "Registro civil",
        "12" => "T.I.",
        "21" => "Tarjeta de extranjería",
        "47" => "PEP",
        "50" => "NIT de otro país",
        "91" => "NUIP",
        "" => "Identificación",
        otro => otro,
    };
    match &p.dv {
        Some(dv) => format!("{tipo} {}-{dv}", p.identificacion),
        None => format!("{tipo} {}", p.identificacion),
    }
}

fn tabla_tributos(l: &mut Lienzo<'_>, titulo: &str, t: &[Tributo]) {
    if t.is_empty() {
        return;
    }
    l.seccion(titulo);
    let columnas = |a: &str, b: &str, c: &str, d: &str| {
        fila(&[
            Columna::texto(a, 20),
            Columna::texto(b, 26),
            Columna::valor(c, 26, true),
            Columna::valor(d, 26, true),
        ])
    };
    for r in columnas("Tributo", "Tarifa", "Base", "Valor") {
        l.mono(&r);
    }
    for x in t {
        for r in columnas(&x.nombre, &x.tarifa, &x.base, &x.valor) {
            l.mono(&r);
        }
    }
}

fn fecha_pdf(fecha: &str, hora: &str) -> String {
    let f: String = fecha.chars().filter(char::is_ascii_digit).take(8).collect();
    let h: String = hora.chars().filter(char::is_ascii_digit).take(6).collect();
    if f.len() == 8 && h.len() == 6 {
        format!("D:{f}{h}-05'00'")
    } else {
        "D:19700101000000Z".to_owned()
    }
}

/// Genera el PDF de `d`.
///
/// # Errors
/// [`ErrorPdf::Qr`].
pub fn generar(d: &Datos) -> Result<Vec<u8>, ErrorPdf> {
    let mut l = Lienzo {
        d,
        qr: matriz_qr(&d.qr)?,
        paginas: Vec::new(),
        y: ALTO,
    };
    l.nueva_pagina();

    // Datos del documento.
    l.par("Fecha de emisión", &format!("{} {}", d.fecha, d.hora));
    if let Some(v) = &d.vencimiento {
        l.par("Fecha de vencimiento", v);
    }
    l.par("Moneda", &d.moneda);
    l.par("Forma de pago", &d.pago);
    if let Some(r) = &d.resolucion {
        l.par(
            "Numeración autorizada",
            &format!(
                "Resolución DIAN No. {} del {} al {}, prefijo {} del {} al {}",
                r.numero, r.desde_fecha, r.hasta_fecha, r.prefijo, r.desde, r.hasta
            ),
        );
    }
    if let Some(r) = &d.referencia {
        l.seccion("Documento referenciado");
        l.par("Factura", &format!("{} del {}", r.numero, r.fecha));
        l.par("CUFE de la factura", &r.cufe);
        if let Some(m) = &r.motivo {
            l.par("Motivo", m);
        }
    }

    // Adquirente.
    l.seccion("Adquirente");
    let a = d.adquirente.clone();
    l.par("Nombre o razón social", &a.razon_social);
    l.par("Identificación", &identificacion(&a));
    l.par("Responsabilidades fiscales", &a.responsabilidades);
    l.par("Dirección", &a.direccion);
    if let Some(c) = &a.correo {
        l.par("Correo", c);
    }
    if let Some(t) = &a.telefono {
        l.par("Teléfono", t);
    }

    // Líneas.
    l.seccion("Detalle");
    // 128 caracteres caben a 7 pt en el ancho útil; 4+36+14+4+20+20+22
    // + 6 separadores = 126. Un valor más ancho sigue en el renglón
    // siguiente (cantidades de hasta 15 enteros y 6 decimales, §anexo).
    let detalle =
        |id: &str, desc: &str, cant: &str, und: &str, precio: &str, imp: &str, total: &str| {
            fila(&[
                Columna::valor(id, 4, false),
                Columna::texto(desc, 36),
                Columna::valor(cant, 14, true),
                Columna::valor(und, 4, false),
                Columna::valor(precio, 20, true),
                Columna::texto(imp, 20),
                Columna::valor(total, 22, true),
            ])
        };
    for r in detalle(
        "#",
        "Descripción",
        "Cantidad",
        "Und",
        "Valor unitario",
        "Impuestos",
        "Total",
    ) {
        l.mono(&r);
    }
    for x in &d.lineas {
        let desc = if x.gratis {
            format!("{} (muestra gratis / sin costo)", x.descripcion)
        } else {
            x.descripcion.clone()
        };
        for r in detalle(
            &x.id,
            &desc,
            &x.cantidad,
            &x.unidad,
            &x.precio,
            &x.impuestos,
            &x.total,
        ) {
            l.mono(&r);
        }
    }

    tabla_tributos(&mut l, "Impuestos", &d.impuestos);
    tabla_tributos(&mut l, "Retenciones (informativas)", &d.retenciones);

    l.seccion(&format!("Totales ({})", d.moneda));
    for (etiqueta, valor) in &d.totales {
        for r in fila(&[
            Columna::texto(etiqueta, 40),
            Columna::valor(valor, 40, true),
        ]) {
            l.mono(&r);
        }
    }

    // CUFE, notas y leyendas.
    l.seccion(&d.etiqueta_cufe);
    l.mono(&d.cufe);
    if !d.notas.is_empty() {
        l.seccion("Notas");
        for n in d.notas.clone() {
            l.parrafo(&n);
        }
    }
    l.seccion("Leyendas");
    l.parrafo(&format!(
        "Representación gráfica de la {} {}. El documento con valor legal es el XML firmado; verifíquelo en la DIAN con el código QR.",
        d.titulo.to_lowercase(),
        d.numero
    ));
    if let Some(v) = &d.validacion {
        l.parrafo(v);
    }
    // Solo datos del XML (§5.8, pág. 20): sts:ProviderID y sts:SoftwareID.
    let software = if d.software_id.is_empty() {
        format!("Proveedor del software (NIT): {}.", d.proveedor_software)
    } else {
        format!(
            "Proveedor del software (NIT): {}. Identificador del software (SoftwareID): {}.",
            d.proveedor_software, d.software_id
        )
    };
    l.parrafo(&software);
    if d.ambiente == "2" {
        l.parrafo("AMBIENTE DE HABILITACIÓN (PRUEBAS): DOCUMENTO SIN VALIDEZ FISCAL.");
    }
    l.parrafo(&format!("Consulta: {}", d.url_consulta));

    // Pie con la numeración de páginas (segunda pasada).
    let total = l.paginas.len();
    for (i, p) in l.paginas.iter_mut().enumerate() {
        p.linea(MARGEN, MARGEN + 14.0, ANCHO - 2.0 * MARGEN);
        p.texto(
            MARGEN,
            MARGEN + 4.0,
            Fuente::Normal,
            6.5,
            &format!(
                "{} {} - {} {} - Página {} de {}",
                d.titulo,
                d.numero,
                d.etiqueta_cufe,
                d.cufe.chars().take(24).collect::<String>(),
                i + 1,
                total
            ),
        );
    }
    let meta = Metadatos {
        titulo: format!("{} {}", d.titulo, d.numero),
        fecha: fecha_pdf(&d.fecha, &d.hora),
    };
    Ok(pdf::serializar(&l.paginas, ANCHO, ALTO, &meta))
}

/// Representación gráfica del XML firmado; con el `ApplicationResponse` de
/// la DIAN agrega la leyenda de validación.
///
/// # Errors
/// [`ErrorPdf`].
pub fn representacion(
    xml_firmado: &[u8],
    application_response: Option<&[u8]>,
) -> Result<Vec<u8>, ErrorPdf> {
    let validacion = match application_response {
        Some(ar) => {
            let v = fe_ubl::attached::leer_validacion(ar)
                .map_err(|_| ErrorPdf::Xml("ApplicationResponse"))?;
            Some(format!(
                "Documento validado por la DIAN el {} a las {} (código {}).",
                v.fecha, v.hora, v.codigo
            ))
        }
        None => None,
    };
    generar(&datos::desde_xml(xml_firmado, validacion)?)
}

/// Leyenda de la representación gráfica de la factura de talonario
/// (contingencia tipo 03) antes de su transmisión.
pub const LEYENDA_TALONARIO: &str = "Factura de talonario expedida en contingencia \
    (inconveniente tecnológico del facturador). Pendiente de transcripción como factura tipo 03 \
    y de validación de la DIAN.";

/// Representación gráfica de la **factura de talonario** que se entrega al
/// adquirente durante la contingencia (Res. DIAN 000227 de 2025, art.
/// 1.5.1.5.9.1): el XML firmado tipo 03 aún sin validar, con
/// [`LEYENDA_TALONARIO`] en lugar de la leyenda de validación. Solo para
/// facturas `03`.
///
/// # Errors
/// [`ErrorPdf`]; `ErrorPdf::Xml` si no es una factura tipo 03.
pub fn representacion_talonario(xml_firmado: &[u8]) -> Result<Vec<u8>, ErrorPdf> {
    let d = datos::desde_xml(xml_firmado, Some(LEYENDA_TALONARIO.to_owned()))?;
    if d.tipo_codigo != "03" {
        return Err(ErrorPdf::Xml("InvoiceTypeCode"));
    }
    generar(&d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadatos_del_crate() {
        assert_eq!(NOMBRE, "fe-pdf");
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn envolver_y_celdas() {
        assert_eq!(envolver("uno dos tres", 7), vec!["uno dos", "tres"]);
        assert_eq!(envolver("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        assert_eq!(envolver("", 4), vec![""]);
        assert_eq!(celda("ab", 4, true), "  ab");
        // Nunca recorta.
        assert_eq!(celda("abcdef", 4, false), "abcdef");
        assert_eq!(trozos("123456789", 4), vec!["1234", "»567", "»89"]);
        assert_eq!(trozos("1234", 4), vec!["1234"]);
        assert_eq!(trozos("", 4), vec![""]);
        assert!(
            trozos("123456789", 4)
                .iter()
                .all(|x| x.chars().count() <= 4)
        );
    }

    #[test]
    fn cantidad_y_valor_largos_no_pierden_digitos() {
        // 15 enteros y 6 decimales (máximo del anexo), con separadores.
        let cantidad = "123456789012345.123456";
        let valor = "999,999,999,999,999.99";
        let r = fila(&[
            Columna::valor("1", 4, false),
            Columna::texto("Servicio", 36),
            Columna::valor(cantidad, 14, true),
            Columna::valor(valor, 20, true),
        ]);
        assert!(r.len() >= 2, "{r:?}");
        // Los renglones de continuación llevan la marca, el primero no.
        assert!(!r[0].contains(CONTINUACION));
        assert!(r[1].contains(CONTINUACION), "{r:?}");
        let pegado: String = r
            .iter()
            .map(|x| x.chars().skip(4 + 1 + 36 + 1).take(14).collect::<String>())
            .map(|x| x.trim().trim_start_matches(CONTINUACION).to_owned())
            .collect();
        assert_eq!(pegado, cantidad);
        let pegado: String = r
            .iter()
            .map(|x| x.chars().skip(4 + 1 + 36 + 1 + 14 + 1).collect::<String>())
            .map(|x| x.trim().trim_start_matches(CONTINUACION).to_owned())
            .collect();
        assert_eq!(pegado, valor);
    }

    #[test]
    fn fechas_pdf() {
        assert_eq!(
            fecha_pdf("2026-12-18", "10:31:00-05:00"),
            "D:20261218103100-05'00'"
        );
        assert_eq!(fecha_pdf("", ""), "D:19700101000000Z");
    }

    #[test]
    fn qr_de_la_url() {
        let (w, m) =
            matriz_qr("https://catalogo-vpfe-hab.dian.gov.co/document/searchqr?documentkey=abc")
                .unwrap();
        assert_eq!(m.len(), w * w);
        assert!(w >= 21);
    }
}
