//! Vectores de CUFE/CUDE y `SoftwareSecurityCode` sacados de los XML de
//! ejemplo de la Caja de herramientas DIAN v1.9
//! (`docs/dian/caja/Ejemplificaciones/XMLs de ejemplo/`).
//!
//! **Secretos:** la clave técnica `fc8eac42…162c` y los PIN `20191`, `14789`
//! y `85802` son **públicos**: la clave aparece en claro en los `cbc:Note`
//! de los ejemplos (cadena completa del CUFE) y los PIN se recuperaron del
//! `SoftwareSecurityCode` de esos mismos ejemplos. Pertenecen al set de
//! pruebas de habilitación de la DIAN, no a este proyecto.
//!
//! Hallazgos:
//! - En 8 ejemplos `verificar_cufe` reproduce el `cbc:UUID` directamente
//!   desde el XML.
//! - En otros 9, el `cbc:Note` (la cadena que se hasheó) trae como `NitOFE`
//!   900508908 y el XML trae 800197268 (el NIT de la DIAN): los ejemplos se
//!   anonimizaron después de calcular el UUID. Con `NitOFE` = 900508908 el
//!   resto de campos, leídos del XML, reproduce el UUID exacto.
//! - En el resto el XML se editó más (montos, fechas) después de calcular el
//!   UUID, o el UUID no corresponde a ninguna combinación probada; se fija el
//!   resultado para detectar cambios.
//!
//! `SoftwareSecurityCode` (`SHA384(SoftwareID + PIN + cbc:ID)`): 30 de 39
//! coinciden con el `cbc:ID` del XML y uno de los PIN públicos. Los otros 9:
//! - "Exento de IVA" y "Excluido de IVA": se calcularon con `cbc:ID` =
//!   `SETP990000002` y PIN `20191`; el XML trae `SETP990000001` porque el ID
//!   se editó después ([`ssc_de_exento_y_excluido_con_el_id_original`]).
//! - Los 7 IBUA/ICUI/INPP comparten `SoftwareID`, `cbc:ID` (`SETG982000192`)
//!   y el mismo SSC, calculado con un PIN que no está en los ejemplos.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use fe_crypto::{ClaveTecnica, PinSoftware, cude, cufe, software_security_code};
use fe_ubl::leer::{Nodo, leer};
use fe_ubl::{ESQUEMA_CUFE, SecretoCufe, campos_cufe, verificar_cufe};

/// Clave técnica pública del set de pruebas (en claro en los `cbc:Note`).
const CLAVE_PUBLICA: &str = "fc8eac422eba16e22ffd8c6f94b3f40a6e38162c";
/// PIN público de las notas de los ejemplos (en claro en sus `cbc:Note`).
const PIN_PUBLICO: &str = "20191";
/// NIT del emisor con que se calcularon los UUID (en los `cbc:Note`).
const NIT_NOTE: &str = "900508908";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cufe {
    /// `verificar_cufe` sobre el XML tal cual.
    Directo,
    /// Con `NitOFE` = [`NIT_NOTE`].
    ConNitDelNote,
    /// No se reproduce.
    No,
}

/// (archivo, resultado del CUFE/CUDE, PIN del `SoftwareSecurityCode`).
const EJEMPLOS: &[(&str, Cufe, Option<&str>)] = &[
    ("Combustible.xml", Cufe::ConNitDelNote, Some("20191")),
    ("Compra o Venta de Divisas.xml", Cufe::No, Some("20191")),
    ("Consumidor Final.xml", Cufe::Directo, Some("14789")),
    (
        "CreditNote impuestos salidables.xml",
        Cufe::No,
        Some("20191"),
    ),
    ("CreditNote.xml", Cufe::ConNitDelNote, Some("20191")),
    (
        "DebitNote impuestos salidables.xml",
        Cufe::No,
        Some("20191"),
    ),
    ("DebitNote.xml", Cufe::ConNitDelNote, Some("20191")),
    (
        "Ejemplicacion Impuestos Saludables.xml",
        Cufe::Directo,
        Some("20191"),
    ),
    ("Ejemplificacion Licores-ICL-1.xml", Cufe::No, Some("20191")),
    ("Ejemplificacion Licores-ICL-2.xml", Cufe::No, Some("20191")),
    ("Ejemplificacion Licores-ICL.xml", Cufe::No, Some("20191")),
    ("Ejemplificacion Licores.xml", Cufe::No, Some("20191")),
    (
        "Ejemplificacion Muestras Gratis.xml",
        Cufe::Directo,
        Some("20191"),
    ),
    ("Ejemplificacion Propina.xml", Cufe::No, Some("20191")),
    (
        "Ejemplificacion cambio otra Moneda.xml",
        Cufe::No,
        Some("20191"),
    ),
    (
        "Ejemplificacion nota credito sin referencia a factura.xml",
        Cufe::No,
        Some("85802"),
    ),
    (
        "Ejemplificacion nota debito sin referencia a factura.xml",
        Cufe::No,
        Some("20191"),
    ),
    (
        "Ejemplificacion otra Moneda  UBLExtension-CustomTagGneral-InvoiceLine.xml",
        Cufe::No,
        Some("20191"),
    ),
    (
        "Ejemplificación Impuesto especial para la estabilidad fiscal.xml",
        Cufe::Directo,
        Some("20191"),
    ),
    (
        "EmisorAutoretenedor.xml",
        Cufe::ConNitDelNote,
        Some("20191"),
    ),
    ("Excluido de IVA.xml", Cufe::Directo, None),
    ("ExcluidosExentos.xml", Cufe::ConNitDelNote, Some("20191")),
    ("Exento de IVA.xml", Cufe::Directo, None),
    ("Exportacion.xml", Cufe::ConNitDelNote, Some("20191")),
    ("Factura otra Moneda.xml", Cufe::Directo, Some("20191")),
    ("Generica ingresos terceros.xml", Cufe::No, Some("20191")),
    ("Generica.xml", Cufe::No, Some("20191")),
    (
        "GenericaPagoAnticipado.xml",
        Cufe::ConNitDelNote,
        Some("20191"),
    ),
    ("Mandatos.xml", Cufe::ConNitDelNote, Some("20191")),
    ("Multiples Adquirientes.xml", Cufe::Directo, Some("14789")),
    ("Servicios.xml", Cufe::ConNitDelNote, Some("20191")),
    ("Transporte de Carga.xml", Cufe::No, Some("20191")),
    ("ejemplificacionIBUA-1.xml", Cufe::No, None),
    ("ejemplificacionIBUA-2.xml", Cufe::No, None),
    ("ejemplificacionIBUA-3.xml", Cufe::No, None),
    ("ejemplificacionIBUA.xml", Cufe::No, None),
    ("ejemplificacionICUI-1.xml", Cufe::No, None),
    ("ejemplificacionICUI.xml", Cufe::No, None),
    ("ejemplificacionINPP.xml", Cufe::No, None),
];

fn carpeta() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/dian/caja/Ejemplificaciones/XMLs de ejemplo")
}

fn cargar(nombre: &str) -> String {
    let t = std::fs::read_to_string(carpeta().join(nombre)).unwrap();
    t.trim_start_matches('\u{feff}').to_owned()
}

fn clave() -> ClaveTecnica {
    ClaveTecnica::nueva(CLAVE_PUBLICA.to_owned()).unwrap()
}

fn pin(p: &str) -> PinSoftware {
    PinSoftware::nuevo(p.to_owned()).unwrap()
}

fn dian(raiz: &Nodo) -> &Nodo {
    raiz.ruta(&["UBLExtensions"]).unwrap().hijos[0]
        .ruta(&["ExtensionContent", "DianExtensions"])
        .unwrap()
}

#[test]
fn la_tabla_cubre_todos_los_ejemplos() {
    let mut archivos: Vec<String> = std::fs::read_dir(carpeta())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "xml"))
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    archivos.sort();
    let tabla: Vec<&str> = EJEMPLOS.iter().map(|e| e.0).collect();
    assert_eq!(archivos, tabla);
}

#[test]
fn cufe_y_cude_de_los_ejemplos() {
    let (c, p) = (clave(), pin(PIN_PUBLICO));
    let mut reproducidos = 0;
    for &(nombre, esperado, _) in EJEMPLOS {
        let xml = cargar(nombre);
        let campos = campos_cufe(&leer(&xml).unwrap()).unwrap();
        let es_cufe = campos.esquema == ESQUEMA_CUFE;
        let secreto = if es_cufe {
            SecretoCufe::ClaveTecnica(&c)
        } else {
            SecretoCufe::Pin(&p)
        };
        let directo = verificar_cufe(&xml, secreto).is_ok();
        let mut con_nit = campos.clone();
        con_nit.nit_emisor = NIT_NOTE.into();
        let h = if es_cufe {
            cufe(&con_nit.datos(), &c)
        } else {
            cude(&con_nit.datos(), &p)
        }
        .unwrap();
        let obtenido = match (directo, h.as_str() == campos.uuid) {
            (true, _) => Cufe::Directo,
            (false, true) => Cufe::ConNitDelNote,
            (false, false) => Cufe::No,
        };
        assert_eq!(obtenido, esperado, "{nombre}");
        if obtenido != Cufe::No {
            reproducidos += 1;
        }
    }
    assert_eq!(reproducidos, 17);
}

/// En los que reproducen con el NIT del `Note`, la cadena del `Note` es
/// exactamente la nuestra + secreto + ambiente.
#[test]
fn cadena_coincide_con_el_note() {
    for &(nombre, esperado, _) in EJEMPLOS {
        if esperado != Cufe::ConNitDelNote {
            continue;
        }
        let raiz = leer(&cargar(nombre)).unwrap();
        let mut campos = campos_cufe(&raiz).unwrap();
        campos.nit_emisor = NIT_NOTE.into();
        let secreto = if campos.esquema == ESQUEMA_CUFE {
            CLAVE_PUBLICA
        } else {
            PIN_PUBLICO
        };
        let note = raiz
            .todos("Note")
            .map(|n| n.texto.trim())
            .find(|n| n.len() > 60 && !n.contains(' '))
            .unwrap();
        let esperado = format!(
            "{}{}{}",
            campos.datos().cadena_publica(),
            secreto,
            campos.ambiente.as_code()
        );
        assert_eq!(note, esperado, "{nombre}");
    }
}

#[test]
fn software_security_code_de_los_ejemplos() {
    let mut coincidencias = 0;
    for &(nombre, _, pin_ssc) in EJEMPLOS {
        let raiz = leer(&cargar(nombre)).unwrap();
        let numero = raiz.texto_en(&["ID"]).unwrap().trim();
        let d = dian(&raiz);
        let sid = d
            .texto_en(&["SoftwareProvider", "SoftwareID"])
            .unwrap()
            .trim();
        let ssc = d.texto_en(&["SoftwareSecurityCode"]).unwrap().trim();
        let encontrado = ["20191", "14789", "85802"]
            .into_iter()
            .find(|c| software_security_code(sid, &pin(c), numero).unwrap() == ssc);
        assert_eq!(encontrado, pin_ssc, "{nombre}");
        coincidencias += usize::from(encontrado.is_some());
    }
    assert_eq!(coincidencias, 30);
}

/// Vector verificado: el SSC de "Exento de IVA" y "Excluido de IVA" es el
/// del `cbc:ID` original `SETP990000002` con el PIN público `20191`.
#[test]
fn ssc_de_exento_y_excluido_con_el_id_original() {
    for nombre in ["Exento de IVA.xml", "Excluido de IVA.xml"] {
        let raiz = leer(&cargar(nombre)).unwrap();
        assert_eq!(raiz.texto_en(&["ID"]).map(str::trim), Some("SETP990000001"));
        let d = dian(&raiz);
        let sid = d
            .texto_en(&["SoftwareProvider", "SoftwareID"])
            .unwrap()
            .trim();
        let ssc = d.texto_en(&["SoftwareSecurityCode"]).unwrap().trim();
        assert_eq!(
            software_security_code(sid, &pin(PIN_PUBLICO), "SETP990000002").unwrap(),
            ssc,
            "{nombre}"
        );
    }
}

/// Los 7 IBUA/ICUI/INPP comparten el mismo SSC (PIN desconocido).
#[test]
fn ssc_compartido_de_ibua_icui_inpp() {
    let sscs: std::collections::BTreeSet<(String, String, String)> = EJEMPLOS
        .iter()
        .filter(|e| e.0.starts_with("ejemplificacionI"))
        .map(|e| {
            let raiz = leer(&cargar(e.0)).unwrap();
            let d = dian(&raiz);
            (
                d.texto_en(&["SoftwareProvider", "SoftwareID"])
                    .unwrap()
                    .trim()
                    .to_owned(),
                raiz.texto_en(&["ID"]).unwrap().trim().to_owned(),
                d.texto_en(&["SoftwareSecurityCode"])
                    .unwrap()
                    .trim()
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(sscs.len(), 1, "{sscs:?}");
    assert_eq!(
        EJEMPLOS
            .iter()
            .filter(|e| e.0.starts_with("ejemplificacionI"))
            .count(),
        7
    );
}
