//! Canonicalización XML: C14N 1.0 inclusiva y C14N exclusiva, sin
//! comentarios.
//!
//! - C14N 1.0: <http://www.w3.org/TR/2001/REC-xml-c14n-20010315> (la que
//!   exige el anexo 1.9 para `ds:SignedInfo`, DC03, pág. 306 y 642).
//! - C14N exclusiva: <http://www.w3.org/2001/10/xml-exc-c14n#> (la de
//!   WS-Security en el sobre SOAP, anexo §15.6, pág. 712).
//!
//! # Seguridad
//!
//! El lector es propio (sobre `quick-xml`), como el de `fe-ubl`:
//! - rechaza `<!DOCTYPE>`: sin DTD, sin entidades externas (XXE) ni bombas
//!   de expansión; solo resuelve las 5 entidades predefinidas y las
//!   referencias numéricas;
//! - limita tamaño, número de elementos y anidamiento ([`Limites`]);
//! - solo UTF-8 (la declaración puede omitir `encoding` o decir `UTF-8`);
//! - exige que todo prefijo esté declarado y que los `Id` sean únicos (las
//!   referencias de la firma se resuelven por `Id`: un `Id` repetido es la
//!   base de los ataques de *signature wrapping*).
//!
//! # Alcance y límites (documentados)
//!
//! Implementa lo que necesitan la firma XAdES (documento completo con la
//! transformación *enveloped*, y subárboles por `Id`) y WS-Security
//! (subárboles con C14N exclusiva y `InclusiveNamespaces`). **No** implementa
//! conjuntos de nodos arbitrarios (XPath), C14N 1.1 ni la variante con
//! comentarios: la verificación rechaza esos algoritmos.
//!
//! Detalles de C14N 1.0 cubiertos: declaración XML y DTD fuera; finales de
//! línea normalizados; atributos normalizados (sin DTD todos son CDATA);
//! referencias resueltas; CDATA como texto; elementos vacíos como
//! `<a></a>`; espacios dentro de etiquetas normalizados; espacios de nombres
//! superfluos eliminados; atributos ordenados por (URI de espacio de nombres,
//! nombre local) y declaraciones por prefijo; escapes canónicos; espacios
//! fuera del elemento raíz eliminados; instrucciones de procesamiento
//! conservadas; y, para un subárbol (*document subset*) con C14N inclusiva,
//! **los espacios de nombres heredados de los ancestros** y los atributos
//! `xml:*` heredados.
//!
//! El punto clásico donde falla una firma XAdES es justamente ese: el
//! `ds:SignedInfo` canónico de una factura lleva `xmlns="urn:...:Invoice-2"`,
//! `xmlns:cac`, `xmlns:cbc`, `xmlns:ext`, `xmlns:sts`, ... aunque en el
//! documento solo estén declarados en la raíz.

use std::collections::HashMap;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

/// Espacio de nombres del prefijo `xml` (siempre declarado).
pub const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
/// `wsu` (WS-Security utility): su `wsu:Id` también identifica elementos.
pub const NS_WSU: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

/// Anidamiento máximo por defecto.
pub const MAX_PROFUNDIDAD: usize = 64;
/// Tamaño máximo por defecto de la entrada: 10 MiB.
pub const MAX_BYTES: usize = 10 * 1024 * 1024;
/// Número máximo por defecto de elementos.
pub const MAX_NODOS: usize = 200_000;

/// Límites del lector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limites {
    /// Bytes de la entrada.
    pub max_bytes: usize,
    /// Elementos del documento.
    pub max_nodos: usize,
    /// Anidamiento.
    pub max_profundidad: usize,
}

impl Default for Limites {
    fn default() -> Self {
        Self {
            max_bytes: MAX_BYTES,
            max_nodos: MAX_NODOS,
            max_profundidad: MAX_PROFUNDIDAD,
        }
    }
}

/// Error al leer o canonicalizar XML.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorXml {
    /// XML mal formado (el detalle no incluye contenido del documento).
    #[error("XML mal formado: {0}")]
    MalFormado(&'static str),
    /// Trae `<!DOCTYPE>` (DTD): prohibido.
    #[error("el XML trae DOCTYPE (DTD): no se admite")]
    Doctype,
    /// Entidad distinta de las 5 predefinidas.
    #[error("entidad no permitida")]
    Entidad,
    /// Codificación distinta de UTF-8.
    #[error("solo se admite XML en UTF-8")]
    Codificacion,
    /// Prefijo sin declarar.
    #[error("prefijo de espacio de nombres sin declarar")]
    PrefijoSinDeclarar,
    /// Entrada más grande que el límite.
    #[error("XML de más de {maximo} bytes")]
    Tamano {
        /// Límite.
        maximo: usize,
    },
    /// Demasiados elementos.
    #[error("XML con más de {maximo} elementos")]
    DemasiadosNodos {
        /// Límite.
        maximo: usize,
    },
    /// Anidamiento excesivo.
    #[error("XML con anidamiento excesivo")]
    Profundidad,
    /// Dos elementos con el mismo `Id`.
    #[error("Id repetido en el documento")]
    IdRepetido,
}

/// Atributo (no declaración de espacio de nombres).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Atributo {
    /// Nombre tal como aparece (`wsu:Id`, `URI`).
    pub qname: String,
    /// Prefijo (vacío si no tiene).
    pub prefijo: String,
    /// Nombre local.
    pub local: String,
    /// URI del espacio de nombres (vacío si no tiene prefijo).
    pub ns: String,
    /// Valor normalizado.
    pub valor: String,
}

/// Hijo de un elemento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hijo {
    /// Elemento (índice en [`Documento`]).
    Elemento(usize),
    /// Texto ya sin escapes (CDATA incluido).
    Texto(String),
    /// Instrucción de procesamiento (objetivo, contenido).
    Pi(String, String),
}

/// Elemento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elemento {
    /// Nombre tal como aparece (`ds:Signature`).
    pub qname: String,
    /// Prefijo (vacío si no tiene).
    pub prefijo: String,
    /// Nombre local.
    pub local: String,
    /// URI del espacio de nombres resuelto (vacío si ninguno).
    pub ns: String,
    /// Declaraciones de espacio de nombres de este elemento
    /// (`""` = espacio por defecto), en orden de aparición.
    pub declaraciones: Vec<(String, String)>,
    /// Atributos, en orden de aparición.
    pub atributos: Vec<Atributo>,
    /// Hijos en orden.
    pub hijos: Vec<Hijo>,
    /// Padre (`None` en la raíz).
    pub padre: Option<usize>,
}

impl Elemento {
    /// Valor del atributo sin espacio de nombres `local`.
    #[must_use]
    pub fn atributo(&self, local: &str) -> Option<&str> {
        self.atributos
            .iter()
            .find(|a| a.ns.is_empty() && a.local == local)
            .map(|a| a.valor.as_str())
    }

    /// Valor del atributo `{ns}local`.
    #[must_use]
    pub fn atributo_ns(&self, ns: &str, local: &str) -> Option<&str> {
        self.atributos
            .iter()
            .find(|a| a.ns == ns && a.local == local)
            .map(|a| a.valor.as_str())
    }

    /// `true` si es `{ns}local`.
    #[must_use]
    pub fn es(&self, ns: &str, local: &str) -> bool {
        self.ns == ns && self.local == local
    }

    /// `Id` del elemento: atributo `Id` sin espacio de nombres o `wsu:Id`.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        self.atributo("Id")
            .or_else(|| self.atributo_ns(NS_WSU, "Id"))
    }
}

/// Documento leído (árbol en un arreglo; el índice 0 no es especial).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Documento {
    elementos: Vec<Elemento>,
    raiz: usize,
    antes: Vec<(String, String)>,
    despues: Vec<(String, String)>,
}

/// Modo de canonicalización.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modo {
    /// C14N 1.0 inclusiva, sin comentarios.
    Inclusiva,
    /// C14N exclusiva, sin comentarios, con la lista `InclusiveNamespaces`
    /// (prefijos; `#default` = espacio por defecto).
    Exclusiva(Vec<String>),
}

fn mal(m: &'static str) -> impl Fn(quick_xml::Error) -> ErrorXml {
    move |_| ErrorXml::MalFormado(m)
}

fn separar(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", qname),
    }
}

/// Ámbito de espacios de nombres durante la lectura.
struct Ambito {
    pila: Vec<Vec<(String, String)>>,
}

impl Ambito {
    fn resolver(&self, prefijo: &str) -> Option<&str> {
        if prefijo == "xml" {
            return Some(NS_XML);
        }
        for nivel in self.pila.iter().rev() {
            if let Some((_, u)) = nivel.iter().rev().find(|(p, _)| p == prefijo) {
                return Some(u.as_str());
            }
        }
        if prefijo.is_empty() { Some("") } else { None }
    }
}

fn abrir(e: &BytesStart<'_>, ambito: &mut Ambito) -> Result<Elemento, ErrorXml> {
    let qname = e.name().as_ref().to_owned();
    let mut declaraciones = Vec::new();
    let mut crudos = Vec::new();
    for a in e.attributes() {
        let a = a.map_err(|_| ErrorXml::MalFormado("atributo inválido o repetido"))?;
        let clave = a.key.as_ref().to_owned();
        let valor = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| ErrorXml::Entidad)?
            .into_owned();
        if clave == "xmlns" {
            declaraciones.push((String::new(), valor));
        } else if let Some(p) = clave.strip_prefix("xmlns:") {
            if valor.is_empty() {
                // Desdeclarar un prefijo es XML 1.1.
                return Err(ErrorXml::MalFormado("prefijo desdeclarado"));
            }
            declaraciones.push((p.to_owned(), valor));
        } else {
            crudos.push((clave, valor));
        }
    }
    ambito.pila.push(declaraciones.clone());
    let (prefijo, local) = separar(&qname);
    let ns = ambito
        .resolver(prefijo)
        .ok_or(ErrorXml::PrefijoSinDeclarar)?
        .to_owned();
    let mut atributos = Vec::with_capacity(crudos.len());
    for (clave, valor) in crudos {
        let (p, l) = separar(&clave);
        let ans = if p.is_empty() {
            String::new()
        } else {
            ambito
                .resolver(p)
                .ok_or(ErrorXml::PrefijoSinDeclarar)?
                .to_owned()
        };
        if atributos
            .iter()
            .any(|x: &Atributo| x.ns == ans && x.local == l)
        {
            return Err(ErrorXml::MalFormado("atributo repetido"));
        }
        atributos.push(Atributo {
            prefijo: p.to_owned(),
            local: l.to_owned(),
            ns: ans,
            valor,
            qname: clave,
        });
    }
    Ok(Elemento {
        prefijo: prefijo.to_owned(),
        local: local.to_owned(),
        ns,
        qname,
        declaraciones,
        atributos,
        hijos: Vec::new(),
        padre: None,
    })
}

impl Documento {
    /// Lee un documento con los [`Limites`] por defecto.
    ///
    /// # Errors
    /// [`ErrorXml`].
    pub fn leer(xml: &[u8]) -> Result<Self, ErrorXml> {
        Self::leer_con(xml, &Limites::default())
    }

    /// Lee un documento con límites propios.
    ///
    /// # Errors
    /// [`ErrorXml`].
    #[allow(clippy::too_many_lines)]
    pub fn leer_con(xml: &[u8], limites: &Limites) -> Result<Self, ErrorXml> {
        if xml.len() > limites.max_bytes {
            return Err(ErrorXml::Tamano {
                maximo: limites.max_bytes,
            });
        }
        let xml = xml.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(xml);
        let texto = std::str::from_utf8(xml).map_err(|_| ErrorXml::Codificacion)?;
        let mut reader = Reader::from_str(texto);
        reader.config_mut().check_end_names = true;
        let mut elementos: Vec<Elemento> = Vec::new();
        let mut pila: Vec<usize> = Vec::new();
        let mut ambito = Ambito { pila: Vec::new() };
        let mut raiz: Option<usize> = None;
        let mut antes = Vec::new();
        let mut despues = Vec::new();
        let mut primero = true;

        let agregar = |elementos: &mut Vec<Elemento>,
                       pila: &[usize],
                       mut el: Elemento,
                       raiz: &mut Option<usize>|
         -> Result<usize, ErrorXml> {
            if elementos.len() >= limites.max_nodos {
                return Err(ErrorXml::DemasiadosNodos {
                    maximo: limites.max_nodos,
                });
            }
            if pila.len() >= limites.max_profundidad {
                return Err(ErrorXml::Profundidad);
            }
            let idx = elementos.len();
            el.padre = pila.last().copied();
            if let Some(&p) = pila.last() {
                elementos
                    .get_mut(p)
                    .ok_or(ErrorXml::MalFormado("árbol"))?
                    .hijos
                    .push(Hijo::Elemento(idx));
            } else if raiz.is_some() {
                return Err(ErrorXml::MalFormado("más de un elemento raíz"));
            } else {
                *raiz = Some(idx);
            }
            elementos.push(el);
            Ok(idx)
        };

        fn texto_en(elementos: &mut [Elemento], pila: &[usize], t: &str) -> Result<(), ErrorXml> {
            match pila.last() {
                Some(&p) => {
                    let el = elementos.get_mut(p).ok_or(ErrorXml::MalFormado("árbol"))?;
                    if let Some(Hijo::Texto(s)) = el.hijos.last_mut() {
                        s.push_str(t);
                    } else {
                        el.hijos.push(Hijo::Texto(t.to_owned()));
                    }
                    Ok(())
                }
                // Fuera de la raíz solo se admite espacio en blanco.
                None if t.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) => Ok(()),
                None => Err(ErrorXml::MalFormado("texto fuera del elemento raíz")),
            }
        }

        loop {
            let ev = reader.read_event().map_err(mal("sintaxis"))?;
            let es_decl = matches!(ev, Event::Decl(_));
            match ev {
                Event::Decl(d) => {
                    if !primero {
                        return Err(ErrorXml::MalFormado("declaración XML fuera de lugar"));
                    }
                    if let Some(enc) = d.encoding() {
                        let enc = enc.map_err(|_| ErrorXml::Codificacion)?;
                        if !enc.eq_ignore_ascii_case("utf-8") {
                            return Err(ErrorXml::Codificacion);
                        }
                    }
                    let v = d.version().map_err(|_| ErrorXml::MalFormado("versión"))?;
                    if v.as_ref() != "1.0" {
                        return Err(ErrorXml::MalFormado("solo XML 1.0"));
                    }
                }
                Event::DocType(_) => return Err(ErrorXml::Doctype),
                Event::Start(e) => {
                    let el = abrir(&e, &mut ambito)?;
                    let idx = agregar(&mut elementos, &pila, el, &mut raiz)?;
                    pila.push(idx);
                }
                Event::Empty(e) => {
                    let el = abrir(&e, &mut ambito)?;
                    ambito.pila.pop();
                    agregar(&mut elementos, &pila, el, &mut raiz)?;
                }
                Event::End(_) => {
                    pila.pop()
                        .ok_or(ErrorXml::MalFormado("cierre sin apertura"))?;
                    ambito.pila.pop();
                }
                Event::Text(t) => {
                    let c = t.xml10_content();
                    texto_en(&mut elementos, &pila, &c)?;
                }
                Event::CData(t) => {
                    if pila.is_empty() {
                        return Err(ErrorXml::MalFormado("CDATA fuera del elemento raíz"));
                    }
                    let c = t.xml10_content();
                    texto_en(&mut elementos, &pila, &c)?;
                }
                Event::GeneralRef(r) => {
                    if pila.is_empty() {
                        return Err(ErrorXml::MalFormado("referencia fuera del elemento raíz"));
                    }
                    let s = if r.is_char_ref() {
                        let c = r
                            .resolve_char_ref()
                            .map_err(|_| ErrorXml::MalFormado("referencia numérica"))?
                            .ok_or(ErrorXml::MalFormado("referencia numérica"))?;
                        c.to_string()
                    } else {
                        let nombre = r.xml10_content();
                        match nombre.as_ref() {
                            "amp" => "&",
                            "lt" => "<",
                            "gt" => ">",
                            "quot" => "\"",
                            "apos" => "'",
                            _ => return Err(ErrorXml::Entidad),
                        }
                        .to_owned()
                    };
                    texto_en(&mut elementos, &pila, &s)?;
                }
                Event::PI(pi) => {
                    let objetivo = pi.target().to_owned();
                    let contenido = pi.content().trim_start().to_owned();
                    let par = (objetivo, contenido);
                    match (pila.last(), raiz) {
                        (Some(&p), _) => elementos
                            .get_mut(p)
                            .ok_or(ErrorXml::MalFormado("árbol"))?
                            .hijos
                            .push(Hijo::Pi(par.0, par.1)),
                        (None, None) => antes.push(par),
                        (None, Some(_)) => despues.push(par),
                    }
                }
                Event::Comment(_) => {}
                Event::Eof => break,
            }
            if !es_decl {
                primero = false;
            }
        }
        if !pila.is_empty() {
            return Err(ErrorXml::MalFormado("elementos sin cerrar"));
        }
        let raiz = raiz.ok_or(ErrorXml::MalFormado("sin elemento raíz"))?;
        let doc = Self {
            elementos,
            raiz,
            antes,
            despues,
        };
        doc.verificar_ids()?;
        Ok(doc)
    }

    fn verificar_ids(&self) -> Result<(), ErrorXml> {
        let mut vistos: HashMap<&str, ()> = HashMap::new();
        for e in &self.elementos {
            if let Some(id) = e.id()
                && vistos.insert(id, ()).is_some()
            {
                return Err(ErrorXml::IdRepetido);
            }
        }
        Ok(())
    }

    /// Índice de la raíz.
    #[must_use]
    pub fn raiz(&self) -> usize {
        self.raiz
    }

    /// Elemento por índice.
    #[must_use]
    pub fn elemento(&self, idx: usize) -> Option<&Elemento> {
        self.elementos.get(idx)
    }

    /// Número de elementos.
    #[must_use]
    pub fn len(&self) -> usize {
        self.elementos.len()
    }

    /// `true` si no hay elementos (nunca ocurre en un documento leído).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.elementos.is_empty()
    }

    /// Índices de todos los elementos `{ns}local`, en orden de documento.
    #[must_use]
    pub fn buscar_todos(&self, ns: &str, local: &str) -> Vec<usize> {
        let mut v = Vec::new();
        self.recorrer(self.raiz, &mut |i, e| {
            if e.es(ns, local) {
                v.push(i);
            }
        });
        v
    }

    fn recorrer(&self, idx: usize, f: &mut impl FnMut(usize, &Elemento)) {
        let mut pila = vec![idx];
        while let Some(i) = pila.pop() {
            if let Some(e) = self.elementos.get(i) {
                f(i, e);
                for h in e.hijos.iter().rev() {
                    if let Hijo::Elemento(c) = h {
                        pila.push(*c);
                    }
                }
            }
        }
    }

    /// Elemento con ese `Id` (`Id` sin prefijo o `wsu:Id`). Los `Id` son
    /// únicos: se verificó al leer.
    #[must_use]
    pub fn por_id(&self, id: &str) -> Option<usize> {
        self.elementos.iter().position(|e| e.id() == Some(id))
    }

    /// Hijos elemento de `idx`.
    pub fn hijos(&self, idx: usize) -> impl Iterator<Item = usize> + '_ {
        self.elementos
            .get(idx)
            .map(|e| e.hijos.as_slice())
            .unwrap_or_default()
            .iter()
            .filter_map(|h| match h {
                Hijo::Elemento(c) => Some(*c),
                _ => None,
            })
    }

    /// Primer hijo `{ns}local` de `idx`.
    #[must_use]
    pub fn hijo(&self, idx: usize, ns: &str, local: &str) -> Option<usize> {
        self.hijos(idx)
            .find(|&c| self.elementos.get(c).is_some_and(|e| e.es(ns, local)))
    }

    /// Texto directo de `idx` (concatenado).
    #[must_use]
    pub fn texto(&self, idx: usize) -> String {
        let mut s = String::new();
        if let Some(e) = self.elementos.get(idx) {
            for h in &e.hijos {
                if let Hijo::Texto(t) = h {
                    s.push_str(t);
                }
            }
        }
        s
    }

    /// `true` si `desc` es `anc` o está dentro de él.
    #[must_use]
    pub fn contiene(&self, anc: usize, desc: usize) -> bool {
        let mut actual = Some(desc);
        while let Some(i) = actual {
            if i == anc {
                return true;
            }
            actual = self.elementos.get(i).and_then(|e| e.padre);
        }
        false
    }

    /// Espacios de nombres en alcance en `idx` (prefijo → URI; `""` = por
    /// defecto, omitido si es vacío).
    fn en_alcance(&self, idx: usize) -> Vec<(String, String)> {
        let mut cadena = Vec::new();
        let mut actual = Some(idx);
        while let Some(i) = actual {
            cadena.push(i);
            actual = self.elementos.get(i).and_then(|e| e.padre);
        }
        let mut mapa: Vec<(String, String)> = Vec::new();
        for i in cadena.iter().rev() {
            if let Some(e) = self.elementos.get(*i) {
                for (p, u) in &e.declaraciones {
                    if let Some(x) = mapa.iter_mut().find(|(q, _)| q == p) {
                        x.1.clone_from(u);
                    } else {
                        mapa.push((p.clone(), u.clone()));
                    }
                }
            }
        }
        mapa.retain(|(p, u)| !(p.is_empty() && u.is_empty()));
        mapa.sort();
        mapa
    }

    /// Atributos `xml:*` heredados de los ancestros de `idx` (no de `idx`),
    /// el más cercano primero.
    fn xml_heredados(&self, idx: usize) -> Vec<Atributo> {
        let mut v: Vec<Atributo> = Vec::new();
        let mut actual = self.elementos.get(idx).and_then(|e| e.padre);
        while let Some(i) = actual {
            let Some(e) = self.elementos.get(i) else {
                break;
            };
            for a in &e.atributos {
                if a.ns == NS_XML && !v.iter().any(|x| x.local == a.local) {
                    v.push(a.clone());
                }
            }
            actual = e.padre;
        }
        v
    }

    /// Canoniza el documento completo (`URI=""`), omitiendo el subárbol
    /// `excluir` (transformación *enveloped-signature*).
    #[must_use]
    pub fn canonizar_documento(&self, modo: &Modo, excluir: Option<usize>) -> Vec<u8> {
        let mut out = Vec::with_capacity(4096);
        for (t, c) in &self.antes {
            escribir_pi(&mut out, t, c);
            out.push(b'\n');
        }
        let mut r = Render {
            doc: self,
            modo,
            excluir,
            out: &mut out,
        };
        r.elemento(self.raiz, &[], true);
        for (t, c) in &self.despues {
            out.push(b'\n');
            escribir_pi(&mut out, t, c);
        }
        out
    }

    /// Canoniza el subárbol de `idx` (*document subset*): con C14N
    /// inclusiva hereda los espacios de nombres y los `xml:*` de los
    /// ancestros. `excluir` se omite si está dentro.
    #[must_use]
    pub fn canonizar_subarbol(&self, idx: usize, modo: &Modo, excluir: Option<usize>) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        let mut r = Render {
            doc: self,
            modo,
            excluir,
            out: &mut out,
        };
        r.elemento(idx, &[], true);
        out
    }
}

fn escribir_pi(out: &mut Vec<u8>, objetivo: &str, contenido: &str) {
    out.extend_from_slice(b"<?");
    out.extend_from_slice(objetivo.as_bytes());
    if !contenido.is_empty() {
        out.push(b' ');
        out.extend_from_slice(contenido.as_bytes());
    }
    out.extend_from_slice(b"?>");
}

/// Escape canónico de un nodo de texto: `&` `<` `>` y `#xD`.
pub fn escapar_texto(t: &str, out: &mut Vec<u8>) {
    for b in t.bytes() {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'\r' => out.extend_from_slice(b"&#xD;"),
            _ => out.push(b),
        }
    }
}

/// Escape canónico de un valor de atributo: `&` `<` `"` `#x9` `#xA` `#xD`.
pub fn escapar_atributo(t: &str, out: &mut Vec<u8>) {
    for b in t.bytes() {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\t' => out.extend_from_slice(b"&#x9;"),
            b'\n' => out.extend_from_slice(b"&#xA;"),
            b'\r' => out.extend_from_slice(b"&#xD;"),
            _ => out.push(b),
        }
    }
}

/// [`escapar_texto`] a `String`.
#[must_use]
pub fn texto_canonico(t: &str) -> String {
    let mut v = Vec::with_capacity(t.len());
    escapar_texto(t, &mut v);
    String::from_utf8(v).unwrap_or_default()
}

/// [`escapar_atributo`] a `String`.
#[must_use]
pub fn atributo_canonico(t: &str) -> String {
    let mut v = Vec::with_capacity(t.len());
    escapar_atributo(t, &mut v);
    String::from_utf8(v).unwrap_or_default()
}

struct Render<'a> {
    doc: &'a Documento,
    modo: &'a Modo,
    excluir: Option<usize>,
    out: &'a mut Vec<u8>,
}

impl Render<'_> {
    /// `renderizados`: espacios de nombres ya emitidos por los ancestros de
    /// la salida (prefijo → URI). `apice`: primer elemento de la salida.
    fn elemento(&mut self, idx: usize, renderizados: &[(String, String)], apice: bool) {
        if Some(idx) == self.excluir {
            return;
        }
        let Some(e) = self.doc.elementos.get(idx) else {
            return;
        };
        let alcance = self.doc.en_alcance(idx);
        let buscar = |m: &[(String, String)], p: &str| -> Option<String> {
            m.iter().find(|(q, _)| q == p).map(|(_, u)| u.clone())
        };
        // Declaraciones a emitir.
        let mut emitir: Vec<(String, String)> = Vec::new();
        match self.modo {
            Modo::Inclusiva => {
                for (p, u) in &alcance {
                    if buscar(renderizados, p).as_deref() != Some(u.as_str()) {
                        emitir.push((p.clone(), u.clone()));
                    }
                }
                // xmlns="" si un ancestro de la salida emitió un default no vacío
                // y aquí el default es vacío.
                let def_aqui = buscar(&alcance, "").unwrap_or_default();
                let def_antes = buscar(renderizados, "").unwrap_or_default();
                if def_aqui.is_empty() && !def_antes.is_empty() {
                    emitir.push((String::new(), String::new()));
                }
            }
            Modo::Exclusiva(incluidos) => {
                let mut usados: Vec<&str> = vec![e.prefijo.as_str()];
                for a in &e.atributos {
                    if !a.prefijo.is_empty() && a.prefijo != "xml" {
                        usados.push(a.prefijo.as_str());
                    }
                }
                for p in incluidos {
                    let p = if p == "#default" { "" } else { p.as_str() };
                    if p.is_empty() || buscar(&alcance, p).is_some() {
                        usados.push(p);
                    }
                }
                usados.sort_unstable();
                usados.dedup();
                for p in usados {
                    if p == "xml" {
                        continue;
                    }
                    let u = buscar(&alcance, p).unwrap_or_default();
                    let antes = buscar(renderizados, p).unwrap_or_default();
                    if u != antes {
                        emitir.push((p.to_owned(), u));
                    }
                }
            }
        }
        emitir.sort();
        emitir.dedup();
        // Atributos: propios + xml:* heredados en el ápice (solo inclusiva).
        let mut atributos: Vec<&Atributo> = e.atributos.iter().collect();
        let heredados;
        if apice && *self.modo == Modo::Inclusiva {
            heredados = self.doc.xml_heredados(idx);
            for h in &heredados {
                if !atributos
                    .iter()
                    .any(|a| a.ns == NS_XML && a.local == h.local)
                {
                    atributos.push(h);
                }
            }
        }
        atributos.sort_by(|a, b| {
            (a.ns.as_str(), a.local.as_str()).cmp(&(b.ns.as_str(), b.local.as_str()))
        });

        let out = &mut *self.out;
        out.push(b'<');
        out.extend_from_slice(e.qname.as_bytes());
        for (p, u) in &emitir {
            if p.is_empty() {
                out.extend_from_slice(b" xmlns=\"");
            } else {
                out.extend_from_slice(b" xmlns:");
                out.extend_from_slice(p.as_bytes());
                out.extend_from_slice(b"=\"");
            }
            escapar_atributo(u, out);
            out.push(b'"');
        }
        for a in &atributos {
            out.push(b' ');
            if a.ns == NS_XML {
                out.extend_from_slice(b"xml:");
                out.extend_from_slice(a.local.as_bytes());
            } else {
                out.extend_from_slice(a.qname.as_bytes());
            }
            out.extend_from_slice(b"=\"");
            escapar_atributo(&a.valor, out);
            out.push(b'"');
        }
        out.push(b'>');

        let mut nuevos: Vec<(String, String)> = renderizados.to_vec();
        for (p, u) in emitir {
            if let Some(x) = nuevos.iter_mut().find(|(q, _)| *q == p) {
                x.1 = u;
            } else {
                nuevos.push((p, u));
            }
        }
        for h in &e.hijos {
            match h {
                Hijo::Elemento(c) => self.elemento(*c, &nuevos, false),
                Hijo::Texto(t) => escapar_texto(t, self.out),
                Hijo::Pi(t, c) => escribir_pi(self.out, t, c),
            }
        }
        let out = &mut *self.out;
        out.extend_from_slice(b"</");
        out.extend_from_slice(e.qname.as_bytes());
        out.push(b'>');
    }
}

/// C14N 1.0 inclusiva del documento completo.
///
/// # Errors
/// [`ErrorXml`].
pub fn c14n(xml: &[u8]) -> Result<Vec<u8>, ErrorXml> {
    Ok(Documento::leer(xml)?.canonizar_documento(&Modo::Inclusiva, None))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod pruebas {
    use super::*;

    fn inc(x: &str) -> String {
        String::from_utf8(c14n(x.as_bytes()).unwrap()).unwrap()
    }

    #[test]
    fn ejemplos_de_la_especificacion() {
        // §3.1 (sin comentarios), resumido: declaración, PI y espacios fuera.
        assert_eq!(
            inc(
                "<?xml version=\"1.0\"?>\n<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!<!-- c --></doc>\n<?pi-without-data     ?>\n<!-- c2 -->"
            ),
            "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n<doc>Hello, world!</doc>\n<?pi-without-data?>"
        );
        // §3.3: etiquetas de inicio y fin, orden, espacios de nombres superfluos.
        let x = r#"<doc>
   <e1   />
   <e2   ></e2>
   <e3   name = "elem3"   id="elem3"   />
   <e4   name="elem4"   id="elem4"   ></e4>
   <e5 a:attr="out" b:attr="sorted" attr2="all" attr="I'm"
      xmlns:b="http://www.ietf.org"
      xmlns:a="http://www.w3.org"
      xmlns="http://example.org"/>
   <e6 xmlns="" xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="" xmlns:a="http://www.w3.org">
            <e9 xmlns="" xmlns:a="http://www.ietf.org"/>
         </e8>
      </e7>
   </e6>
</doc>"#;
        let esperado = r#"<doc>
   <e1></e1>
   <e2></e2>
   <e3 id="elem3" name="elem3"></e3>
   <e4 id="elem4" name="elem4"></e4>
   <e5 xmlns="http://example.org" xmlns:a="http://www.w3.org" xmlns:b="http://www.ietf.org" attr="I'm" attr2="all" b:attr="sorted" a:attr="out"></e5>
   <e6 xmlns:a="http://www.w3.org">
      <e7 xmlns="http://www.ietf.org">
         <e8 xmlns="">
            <e9 xmlns:a="http://www.ietf.org"></e9>
         </e8>
      </e7>
   </e6>
</doc>"#;
        assert_eq!(inc(x), esperado);
        // §3.4: caracteres y referencias.
        let x = "<doc>\n   <text>First line&#x0d;&#10;Second line</text>\n   <value>&#x32;</value>\n   <compute><![CDATA[value>\"0\" && value<\"10\" ?\"valid\":\"error\"]]></compute>\n   <compute expr='value>\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"'>valid</compute>\n   <norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/>\n</doc>";
        let esperado = "<doc>\n   <text>First line&#xD;\nSecond line</text>\n   <value>2</value>\n   <compute>value&gt;\"0\" &amp;&amp; value&lt;\"10\" ?\"valid\":\"error\"</compute>\n   <compute expr=\"value>&quot;0&quot; &amp;&amp; value&lt;&quot;10&quot; ?&quot;valid&quot;:&quot;error&quot;\">valid</compute>\n   <norm attr=\" '    &#xD;&#xA;&#x9;   ' \"></norm>\n</doc>";
        assert_eq!(inc(x), esperado);
    }

    #[test]
    fn subarbol_hereda_espacios_de_nombres() {
        let x = br#"<a:r xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" xml:lang="es"><b:s Id="x"><b:t>1</b:t></b:s></a:r>"#;
        let doc = Documento::leer(x).unwrap();
        let s = doc.por_id("x").unwrap();
        let inc = doc.canonizar_subarbol(s, &Modo::Inclusiva, None);
        assert_eq!(
            String::from_utf8(inc).unwrap(),
            r#"<b:s xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" Id="x" xml:lang="es"><b:t>1</b:t></b:s>"#
        );
        let exc = doc.canonizar_subarbol(s, &Modo::Exclusiva(vec![]), None);
        assert_eq!(
            String::from_utf8(exc).unwrap(),
            r#"<b:s xmlns:b="urn:b" Id="x"><b:t>1</b:t></b:s>"#
        );
        let exc = doc.canonizar_subarbol(
            s,
            &Modo::Exclusiva(vec!["a".into(), "#default".into()]),
            None,
        );
        assert_eq!(
            String::from_utf8(exc).unwrap(),
            r#"<b:s xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b" Id="x"><b:t>1</b:t></b:s>"#
        );
    }

    #[test]
    fn exclusiva_atributos_con_prefijo() {
        let x = format!(
            r#"<s:E xmlns:s="urn:s" xmlns:u="{NS_WSU}" xmlns:w="urn:w"><s:H><w:To u:Id="t">x</w:To></s:H></s:E>"#
        );
        let doc = Documento::leer(x.as_bytes()).unwrap();
        let t = doc.por_id("t").unwrap();
        let exc = doc.canonizar_subarbol(t, &Modo::Exclusiva(vec![]), None);
        assert_eq!(
            String::from_utf8(exc).unwrap(),
            format!(r#"<w:To xmlns:u="{NS_WSU}" xmlns:w="urn:w" u:Id="t">x</w:To>"#)
        );
        // Un Id con otro espacio de nombres no identifica.
        let doc = Documento::leer(br#"<a xmlns:u="urn:u"><b u:Id="t"/></a>"#).unwrap();
        assert_eq!(doc.por_id("t"), None);
    }

    #[test]
    fn enveloped_excluye_la_firma() {
        let x = br#"<?xml version="1.0" encoding="UTF-8"?><r xmlns:ds="urn:ds"><a>1</a><ds:Signature><ds:X/></ds:Signature><b/></r>"#;
        let doc = Documento::leer(x).unwrap();
        let sig = doc.buscar_todos("urn:ds", "Signature")[0];
        let c = doc.canonizar_documento(&Modo::Inclusiva, Some(sig));
        assert_eq!(
            String::from_utf8(c).unwrap(),
            r#"<r xmlns:ds="urn:ds"><a>1</a><b></b></r>"#
        );
    }

    #[test]
    fn seguridad_del_lector() {
        let xxe = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>"#;
        assert_eq!(Documento::leer(xxe), Err(ErrorXml::Doctype));
        assert_eq!(Documento::leer(b"<a>&x;</a>"), Err(ErrorXml::Entidad));
        assert_eq!(Documento::leer(b"<a b='&x;'/>"), Err(ErrorXml::Entidad));
        assert_eq!(
            Documento::leer(b"<p:a/>"),
            Err(ErrorXml::PrefijoSinDeclarar)
        );
        assert_eq!(
            Documento::leer(b"<a><b Id='1'/><c Id='1'/></a>"),
            Err(ErrorXml::IdRepetido)
        );
        assert_eq!(
            Documento::leer(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"),
            Err(ErrorXml::Codificacion)
        );
        for malo in [
            &b""[..],
            b"<a>",
            b"<a></b>",
            b"<a/><b/>",
            b"x<a/>",
            b"<a x='1' x='2'/>",
        ] {
            assert!(Documento::leer(malo).is_err(), "{malo:?}");
        }
        let l = Limites {
            max_bytes: 100,
            max_nodos: 2,
            max_profundidad: 2,
        };
        assert_eq!(
            Documento::leer_con(b"<a><b/><c/></a>", &l),
            Err(ErrorXml::DemasiadosNodos { maximo: 2 })
        );
        assert_eq!(
            Documento::leer_con(b"<a><b><c/></b></a>", &Limites { max_nodos: 10, ..l }),
            Err(ErrorXml::Profundidad)
        );
        let n = MAX_PROFUNDIDAD + 1;
        let x = format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert_eq!(Documento::leer(x.as_bytes()), Err(ErrorXml::Profundidad));
    }

    #[test]
    fn bom_y_espacio_por_defecto_vacio() {
        assert_eq!(inc("\u{feff}<a xmlns=\"\"><b/></a>"), "<a><b></b></a>");
        assert_eq!(
            inc("<a xmlns=\"urn:x\"><b xmlns=\"\"><c xmlns=\"\"/></b></a>"),
            "<a xmlns=\"urn:x\"><b xmlns=\"\"><c></c></b></a>"
        );
    }
}
