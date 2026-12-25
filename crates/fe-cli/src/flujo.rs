//! Ejecución de los subcomandos.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use fe_crypto::{AnclaConfianza, ClaveTecnica, PinSoftware, Signer};
use fe_dian::nombres::TipoArchivo;
use fe_dian::{
    Ambiente, ClaseDocumento, ClienteDian, ConfigCliente, Destino, ErrorDian, EstadoZip,
    MAX_DOCUMENTOS_LOTE, RespuestaDian, URL_HABILITACION,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;
use tracing::{info, warn};

use crate::checklist::{self, Punto, Xsd};
use crate::config::{Config, ConfigFirmador, ConfigNumeracion};
use crate::salida::{EstadoPersistente, Salida, crear_archivo_secreto};
use crate::set::{self, Emision, Firmado, Generado};
use crate::{ArgsEstado, ArgsNumeracion, ArgsTestSet, Cli, Comando};

/// Error de `fe-cli`. Los mensajes no llevan secretos ni XML.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ErrorCli {
    /// Configuración inválida.
    #[error("configuración: {0}")]
    Config(String),
    /// Secretos faltantes o ilegibles.
    #[error("secretos: {0}")]
    Secretos(String),
    /// Generación del set.
    #[error("generación: {0}")]
    Generacion(String),
    /// Firma.
    #[error("firma: {0}")]
    Firma(String),
    /// Directorio de salida.
    #[error("salida: {0}")]
    Salida(String),
    /// Cliente DIAN.
    #[error("DIAN: {0}")]
    Dian(#[from] ErrorDian),
    /// `--simulado` sin la feature `simulado`.
    #[error("este binario se compiló sin la feature `simulado`")]
    SinSimulado,
    /// Tarea interrumpida.
    #[error("tarea interrumpida")]
    Tarea,
}

/// Resultado de la ejecución.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resultado {
    /// Código de salida: `0` todo bien, `1` hubo rechazos, `2` checklist
    /// fallido (no se envió).
    pub codigo: u8,
}

/// Entorno de ejecución: cliente, firmador y datos de emisión.
pub(crate) struct Entorno {
    pub cliente: ClienteDian,
    pub firmador: Arc<dyn Signer>,
    pub emision: Emision,
    pub ancla: AnclaConfianza,
    pub test_set_id: Option<SecretString>,
    pub software_id: SecretString,
    pub nit: String,
    pub nit_proveedor: String,
    pub ppp: String,
    pub numeracion: ConfigNumeracion,
    pub simulado: bool,
    /// Mantiene vivo el simulador (`--simulado`).
    pub _guarda: Option<Box<dyn std::any::Any + Send>>,
}

pub(crate) fn contexto(
    config: &Config,
    software_id: &SecretString,
) -> Result<fe_ubl::ContextoEmision, ErrorCli> {
    let n = &config.numeracion;
    Ok(fe_ubl::ContextoEmision {
        ambiente: Ambiente::Pruebas,
        software_id: software_id.expose_secret().to_owned(),
        proveedor: config.emisor.identificacion.clone(),
        numeracion: Some(fe_ubl::Numeracion {
            resolucion: n.resolucion.clone(),
            vigencia_desde: n.vigencia_desde,
            vigencia_hasta: n.vigencia_hasta,
            prefijo: Some(n.prefijo.clone()),
            desde: n.desde,
            hasta: n.hasta,
        }),
        periodo: None,
    })
}

pub(crate) fn adquirentes(config: &Config) -> Result<Vec<fe_domain::Tercero>, ErrorCli> {
    if config.adquirentes.is_empty() {
        set::adquirentes_por_omision()
    } else {
        Ok(config.adquirentes.clone())
    }
}

/// Entorno real (habilitación): configuración, secretos y firmador.
async fn entorno_real(cli: &Cli) -> Result<Entorno, ErrorCli> {
    let ruta = cli
        .config
        .as_ref()
        .ok_or_else(|| ErrorCli::Config("falta --config".into()))?;
    let config = Config::leer(ruta)?;
    let secretos = config
        .fuente_secretos()?
        .cargar()
        .await
        .map_err(|e| ErrorCli::Secretos(e.to_string()))?;
    let firmador: Arc<dyn Signer> = match config.firmador.clone() {
        ConfigFirmador::P12 { archivo } => {
            let pwd = secretos
                .p12_contrasena
                .clone()
                .ok_or_else(|| ErrorCli::Secretos("falta firma_p12_contrasena".into()))?;
            let f = tokio::task::spawn_blocking(move || {
                fe_crypto::firmador::FirmadorP12Local::abrir(&archivo, &pwd)
            })
            .await
            .map_err(|_| ErrorCli::Tarea)?
            .map_err(|e| ErrorCli::Firma(e.to_string()))?;
            Arc::new(f)
        }
        ConfigFirmador::Vault {
            url,
            montaje,
            llave,
            version_llave,
            token_archivo,
            cadena,
            anclas_tls,
            permitir_http,
        } => {
            // Permisos y contenido; el firmador lo vuelve a leer al firmar.
            fe_dian::secretos::leer_archivo(&token_archivo)
                .map_err(|e| ErrorCli::Secretos(e.to_string()))?
                .ok_or_else(|| ErrorCli::Secretos("token de Vault vacío".into()))?;
            let cadena = crate::config::cadena(&cadena)?;
            let cfg = fe_crypto::firmador::ConfigVault {
                url,
                montaje,
                llave,
                version_llave,
                token_archivo,
                anclas_tls: crate::config::certificados(&anclas_tls)?,
                timeout: Duration::from_secs(10),
                permitir_http,
            };
            let f = tokio::task::spawn_blocking(move || {
                fe_crypto::firmador::FirmadorVaultTransit::nuevo(cfg, cadena)
            })
            .await
            .map_err(|_| ErrorCli::Tarea)?
            .map_err(|e| ErrorCli::Firma(e.to_string()))?;
            Arc::new(f)
        }
    };
    let destino = Destino::nuevo(
        config.url.as_deref().unwrap_or(URL_HABILITACION),
        Ambiente::Pruebas,
    )?;
    let mut cc = ConfigCliente::nueva(destino, config.anclas()?);
    cc.tls_mutuo = config.tls_mutuo;
    let cliente = ClienteDian::nuevo(cc, Arc::clone(&firmador))?;
    let clave = match &secretos.clave_tecnica_rango {
        Some(c) => ClaveTecnica::desde_secreto(c).map_err(|e| ErrorCli::Secretos(e.to_string()))?,
        // Sin clave técnica solo se puede consultar (numeracion, estado).
        None => ClaveTecnica::nueva("sin-clave-tecnica".into())
            .map_err(|e| ErrorCli::Secretos(e.to_string()))?,
    };
    let emision = Emision {
        contexto: contexto(&config, &secretos.software_id)?,
        emisor: config.emisor.clone(),
        adquirentes: adquirentes(&config)?,
        clave,
        pin: PinSoftware::desde_secreto(&secretos.pin)
            .map_err(|e| ErrorCli::Secretos(e.to_string()))?,
    };
    let falta_clave = secretos.clave_tecnica_rango.is_none();
    let mut e = Entorno {
        cliente,
        firmador,
        emision,
        ancla: config.ancla_firma()?,
        test_set_id: secretos.test_set_id.clone(),
        software_id: secretos.software_id.clone(),
        nit: config.nit().to_owned(),
        nit_proveedor: config
            .nit_proveedor
            .clone()
            .unwrap_or_else(|| config.nit().to_owned()),
        ppp: config.ppp.clone(),
        numeracion: config.numeracion.clone(),
        simulado: false,
        _guarda: None,
    };
    if falta_clave && matches!(cli.comando, Comando::TestSet(_)) {
        cerrar(e).await;
        return Err(ErrorCli::Secretos(
            "falta dian_clave_tecnica (obligatoria para el CUFE del set)".into(),
        ));
    }
    e.simulado = false;
    Ok(e)
}

/// Suelta el entorno fuera del runtime (el firmador de Vault usa un
/// cliente HTTP bloqueante).
async fn cerrar(e: Entorno) {
    let _ = tokio::task::spawn_blocking(move || drop(e)).await;
}

pub(crate) async fn ejecutar(cli: Cli) -> Result<Resultado, ErrorCli> {
    let entorno = if cli.simulado {
        #[cfg(feature = "simulado")]
        {
            crate::simulado::entorno().await?
        }
        #[cfg(not(feature = "simulado"))]
        {
            return Err(ErrorCli::SinSimulado);
        }
    } else {
        entorno_real(&cli).await?
    };
    let r = match &cli.comando {
        Comando::TestSet(a) => test_set(&entorno, a).await,
        Comando::Numeracion(a) => numeracion(&entorno, a).await,
        Comando::Estado(a) => estado(&entorno, a).await,
    };
    cerrar(entorno).await;
    r
}

// ---------------------------------------------------------------- test-set

/// Estado final de un documento.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EstadoDocumento {
    /// `StatusCode` 00.
    Aceptado,
    /// Rechazado (reglas en `reglas`).
    Rechazado,
    /// Sin respuesta final tras las consultas.
    SinRespuesta,
}

/// Resultado de un documento del set (va a `resumen.json`).
#[derive(Debug, Clone, Serialize)]
pub struct ResultadoDocumento {
    /// Número.
    pub numero: String,
    /// Clase.
    pub clase: &'static str,
    /// Variante del set.
    pub variante: &'static str,
    /// Nombre del archivo XML.
    pub archivo: String,
    /// CUFE/CUDE.
    pub cufe: String,
    /// CUFE de la factura referenciada (notas).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referencia: Option<String>,
    /// Estado.
    pub estado: EstadoDocumento,
    /// `StatusCode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codigo: Option<String>,
    /// `StatusDescription`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub descripcion: String,
    /// Reglas de rechazo.
    pub reglas: Vec<String>,
    /// Mensajes (rechazos y notificaciones) tal como los entrega la DIAN.
    pub mensajes: Vec<String>,
    /// Número reservado para reenviar el documento rechazado.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reenviar_con_numero: Option<String>,
}

fn clase_texto(c: ClaseDocumento) -> &'static str {
    match c {
        ClaseDocumento::Factura => "factura",
        ClaseDocumento::NotaCredito => "nota_credito",
        ClaseDocumento::NotaDebito => "nota_debito",
        ClaseDocumento::Evento => "evento",
    }
}

fn tipo_archivo(c: ClaseDocumento) -> TipoArchivo {
    match c {
        ClaseDocumento::Factura => TipoArchivo::FacturaVenta,
        ClaseDocumento::NotaCredito => TipoArchivo::NotaCredito,
        ClaseDocumento::NotaDebito => TipoArchivo::NotaDebito,
        ClaseDocumento::Evento => TipoArchivo::ApplicationResponse,
    }
}

fn siguiente_numero(
    estado: &mut EstadoPersistente,
    n: &ConfigNumeracion,
    clase: ClaseDocumento,
) -> Result<String, ErrorCli> {
    Ok(match clase {
        ClaseDocumento::Factura => {
            let x = estado.siguiente_factura.unwrap_or(n.desde).max(n.desde);
            if x > n.hasta {
                return Err(ErrorCli::Generacion("rango de numeración agotado".into()));
            }
            estado.siguiente_factura = Some(x.saturating_add(1));
            format!("{}{x}", n.prefijo)
        }
        ClaseDocumento::NotaCredito => {
            estado.siguiente_nota_credito = estado.siguiente_nota_credito.max(1).saturating_add(1);
            format!("NC{}", estado.siguiente_nota_credito.saturating_sub(1))
        }
        _ => {
            estado.siguiente_nota_debito = estado.siguiente_nota_debito.max(1).saturating_add(1);
            format!("ND{}", estado.siguiente_nota_debito.saturating_sub(1))
        }
    })
}

async fn firmar_todos(
    e: &Entorno,
    generados: Vec<Generado>,
    estado: &mut EstadoPersistente,
) -> Result<Vec<Firmado>, ErrorCli> {
    let anio = set::ahora()?.year();
    let mut con_nombre = Vec::with_capacity(generados.len());
    for g in generados {
        let nombre = estado
            .archivos
            .nombre(tipo_archivo(g.clase), &e.nit, &e.ppp, anio)
            .map_err(|x| ErrorCli::Generacion(x.to_string()))?
            .archivo();
        con_nombre.push((g, nombre));
    }
    let firmador = Arc::clone(&e.firmador);
    tokio::task::spawn_blocking(move || {
        con_nombre
            .into_iter()
            .map(|(g, n)| set::firmar(g, n, firmador.as_ref()))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map_err(|_| ErrorCli::Tarea)?
}

async fn correr_checklist(
    e: &Entorno,
    docs: &[Firmado],
    xsd: &Xsd,
    aceptadas: &HashSet<String>,
) -> Result<Vec<Punto>, ErrorCli> {
    tokio::task::block_in_place(|| {
        let c = checklist::Contexto {
            destino: e.cliente.destino(),
            simulado: e.simulado,
            ancla: &e.ancla,
            emision: &e.emision,
            xsd,
            facturas_aceptadas: aceptadas,
        };
        Ok(docs
            .iter()
            .flat_map(|d| checklist::verificar(d, &c))
            .collect())
    })
}

fn resultado_de(f: &Firmado, r: Option<&RespuestaDian>) -> ResultadoDocumento {
    let (estado, codigo, descripcion, reglas, mensajes) = match r {
        Some(r) => (
            if r.aceptado() {
                EstadoDocumento::Aceptado
            } else {
                EstadoDocumento::Rechazado
            },
            Some(r.codigo_texto.clone()),
            r.descripcion.clone(),
            r.reglas_rechazo(),
            r.errores.iter().map(|m| m.texto.clone()).collect(),
        ),
        None => (
            EstadoDocumento::SinRespuesta,
            None,
            String::new(),
            vec![],
            vec![],
        ),
    };
    ResultadoDocumento {
        numero: f.generado.numero.clone(),
        clase: clase_texto(f.doc.clase()),
        variante: f.generado.variante,
        archivo: f.doc.nombre().to_owned(),
        cufe: f.doc.cufe().to_owned(),
        referencia: f.generado.referencia.clone(),
        estado,
        codigo,
        descripcion,
        reglas,
        mensajes,
        reenviar_con_numero: None,
    }
}

async fn esperar_ms(e: &Entorno, ms: u64) {
    let ms = if e.simulado { ms.min(100) } else { ms };
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

async fn esperar(e: &Entorno, a: &ArgsTestSet) {
    esperar_ms(e, a.intervalo_ms).await;
}

/// Consulta `GetStatus` de un documento hasta un resultado final, hasta
/// `veces` consultas separadas por `espera_ms`.
async fn consultar_documento(
    e: &Entorno,
    espera_ms: u64,
    veces: u32,
    cufe: &str,
) -> Result<Option<RespuestaDian>, ErrorCli> {
    for _ in 0..veces {
        match e.cliente.get_status(cufe).await {
            Ok(r) => return Ok(Some(r)),
            Err(ErrorDian::Rechazado(r)) => return Ok(Some(*r)),
            Err(ErrorDian::Procesando | ErrorDian::NoEncontrado { .. }) => {
                esperar_ms(e, espera_ms).await;
            }
            Err(x) => return Err(x.into()),
        }
    }
    Ok(None)
}

/// Consulta `GetStatusZip` hasta que el ZIP termine.
async fn consultar_zip(
    e: &Entorno,
    a: &ArgsTestSet,
    zip_key: &str,
) -> Result<Option<Vec<RespuestaDian>>, ErrorCli> {
    for _ in 0..a.max_consultas {
        match e.cliente.get_status_zip(zip_key).await {
            Ok(EstadoZip::Terminado(v)) => return Ok(Some(v)),
            Ok(EstadoZip::Procesando) | Err(ErrorDian::NoEncontrado { .. }) => esperar(e, a).await,
            Err(x) => return Err(x.into()),
        }
    }
    Ok(None)
}

#[derive(Serialize)]
struct Lote<'a> {
    zip: &'a str,
    zip_key: Option<&'a str>,
    documentos: Vec<&'a str>,
    errores: Vec<&'a fe_dian::ErrorArchivoLote>,
    /// Timeout o 5xx tras enviar: no se reenvió; se reconcilió por CUFE.
    envio_incierto: bool,
}

/// Envía una tanda con `SendTestSetAsync` y consulta hasta el final.
async fn enviar_tanda(
    e: &Entorno,
    a: &ArgsTestSet,
    salida: &Salida,
    estado: &mut EstadoPersistente,
    docs: &[Firmado],
    test_set_id: &SecretString,
) -> Result<Vec<ResultadoDocumento>, ErrorCli> {
    let mut resultados = Vec::with_capacity(docs.len());
    for tanda in docs.chunks(MAX_DOCUMENTOS_LOTE) {
        let anio = set::ahora()?.year();
        let zip = estado
            .archivos
            .nombre(TipoArchivo::Zip, &e.nit, &e.ppp, anio)
            .map_err(|x| ErrorCli::Generacion(x.to_string()))?
            .archivo();
        // Se persiste antes de enviar: un reenvío nunca repite nombre.
        salida.guardar_estado(estado)?;
        let dian: Vec<_> = tanda.iter().map(|f| f.doc.clone()).collect();
        let mut por_cufe: HashMap<String, RespuestaDian> = HashMap::new();
        let mut lote_json = Lote {
            zip: &zip,
            zip_key: None,
            documentos: tanda.iter().map(|f| f.doc.nombre()).collect(),
            errores: vec![],
            envio_incierto: false,
        };
        let respuesta = e
            .cliente
            .send_test_set_async(&dian, &zip, test_set_id)
            .await;
        let lote;
        match respuesta {
            Ok(l) => {
                lote = l;
                lote_json.zip_key = lote.zip_key.as_deref();
                lote_json.errores = lote.errores.iter().collect();
                if let Some(k) = lote.zip_key.as_deref() {
                    info!(
                        metodo = "GetStatusZip",
                        estado = "consultando",
                        "lote recibido"
                    );
                    if let Some(v) = consultar_zip(e, a, k).await? {
                        for r in v {
                            if let Some(c) = r.clave_documento.clone() {
                                por_cufe.insert(c, r);
                            }
                        }
                    }
                } else {
                    warn!(
                        metodo = "SendTestSetAsync",
                        estado = "rechazado",
                        "lote sin ZipKey"
                    );
                }
            }
            Err(ErrorDian::EnvioIncierto { .. } | ErrorDian::EnvioRecibidoSinRespuesta { .. }) => {
                // Nunca se reenvía un lote que pudo llegar: se reconcilia
                // por CUFE (la DIAN puede tardar minutos en registrarlo).
                lote_json.envio_incierto = true;
                println!(
                    "lote {zip} sin respuesta: no se reenvía; consultando GetStatus por CUFE \
                     (hasta {} consultas cada {} ms)",
                    a.reconciliacion_consultas, a.reconciliacion_ms
                );
            }
            Err(x) => return Err(x.into()),
        }
        salida.escribir_json(&format!("lotes/{zip}.json"), &lote_json)?;
        let sin_zip_key = lote_json.zip_key.is_none() && !lote_json.envio_incierto;
        for f in tanda {
            let mut r = por_cufe.remove(f.doc.cufe());
            if r.is_none() && !sin_zip_key {
                // Faltó en el ZIP o el lote quedó incierto: GetStatus por CUFE.
                let (ms, veces) = if lote_json.envio_incierto {
                    (a.reconciliacion_ms, a.reconciliacion_consultas)
                } else {
                    (a.intervalo_ms, a.max_consultas)
                };
                r = consultar_documento(e, ms, veces, f.doc.cufe()).await?;
            }
            let mut res = resultado_de(f, r.as_ref());
            if res.estado == EstadoDocumento::SinRespuesta {
                res.mensajes.push(
                    "sin resultado: no reenviar; consultar con `fe-cli estado <CUFE>`".into(),
                );
            }
            if sin_zip_key {
                res.estado = EstadoDocumento::Rechazado;
                res.mensajes = lote_json
                    .errores
                    .iter()
                    .map(|x| x.mensaje.clone())
                    .collect();
            }
            let base = f.doc.nombre().trim_end_matches(".xml");
            salida.escribir(&format!("documentos/{}", f.doc.nombre()), f.doc.xml())?;
            if let Some(ar) = r.as_ref().and_then(|r| r.application_response.as_deref()) {
                salida.escribir(&format!("respuestas/{base}-application-response.xml"), ar)?;
            }
            salida.escribir_json(&format!("respuestas/{base}.json"), &res)?;
            info!(
                cufe = %res.cufe,
                nit_emisor = %e.nit,
                estado = ?res.estado,
                codigo = res.codigo.as_deref().unwrap_or(""),
                "documento del set"
            );
            resultados.push(res);
        }
    }
    Ok(resultados)
}

#[derive(Serialize)]
struct Resumen<'a> {
    simulado: bool,
    destino: &'a str,
    aceptados: usize,
    rechazados: usize,
    sin_respuesta: usize,
    documentos: &'a [ResultadoDocumento],
    #[serde(skip_serializing_if = "Option::is_none")]
    nota: Option<&'static str>,
}

fn imprimir_checklist(puntos: &[Punto]) {
    for p in puntos.iter().filter(|p| !p.ok) {
        println!("  FALLO {:<14} {:<11} {}", p.documento, p.punto, p.detalle);
    }
}

async fn test_set(e: &Entorno, a: &ArgsTestSet) -> Result<Resultado, ErrorCli> {
    if a.facturas == 0 && a.notas_credito.saturating_add(a.notas_debito) > 0 {
        return Err(ErrorCli::Config(
            "las notas necesitan al menos una factura".into(),
        ));
    }
    let xsd = match (&a.xsd_raiz, e.simulado) {
        (Some(r), _) => Xsd::Xmllint(r.clone()),
        (None, true) => Xsd::Omitido,
        (None, false) => {
            return Err(ErrorCli::Config(
                "falta --xsd-raiz (validación XSD local)".into(),
            ));
        }
    };
    let test_set_id = e
        .test_set_id
        .as_ref()
        .ok_or_else(|| ErrorCli::Secretos("falta dian_test_set_id".into()))?;
    let salida = Salida::crear(&a.salida)?;
    let mut estado = salida.estado()?;
    let destino = e.cliente.destino().url().to_owned();
    println!(
        "fe-cli test-set: destino {destino}{}",
        if e.simulado { " (simulado)" } else { "" }
    );

    // Tanda 1: facturas.
    let mut generados = Vec::with_capacity(a.facturas);
    for i in 0..a.facturas {
        let numero = siguiente_numero(&mut estado, &e.numeracion, ClaseDocumento::Factura)?;
        generados.push(set::factura(&e.emision, i, &numero, set::ahora()?)?);
    }
    let facturas = firmar_todos(e, generados, &mut estado).await?;
    let puntos = correr_checklist(e, &facturas, &xsd, &HashSet::new()).await?;
    salida.escribir_json("checklist-facturas.json", &puntos)?;
    let total_puntos = puntos.len();
    if puntos.iter().any(|p| !p.ok) {
        println!("checklist de facturas: FALLÓ; no se envía nada");
        imprimir_checklist(&puntos);
        return Ok(Resultado { codigo: 2 });
    }
    println!("checklist de facturas: {total_puntos} puntos OK");
    if a.sin_enviar {
        for f in &facturas {
            salida.escribir(&format!("documentos/{}", f.doc.nombre()), f.doc.xml())?;
        }
        // Los números quedan usados: un reenvío nunca los repite.
        salida.guardar_estado(&estado)?;
        println!("--sin-enviar: documentos en {}", salida.raiz().display());
        return Ok(Resultado { codigo: 0 });
    }
    let mut resultados = enviar_tanda(e, a, &salida, &mut estado, &facturas, test_set_id).await?;
    let aceptadas: Vec<&Firmado> = facturas
        .iter()
        .filter(|f| {
            resultados
                .iter()
                .any(|r| r.cufe == f.doc.cufe() && r.estado == EstadoDocumento::Aceptado)
        })
        .collect();
    let cufes: HashSet<String> = aceptadas.iter().map(|f| f.doc.cufe().to_owned()).collect();

    // Tanda 2: notas que referencian facturas aceptadas.
    let notas_pedidas = a.notas_credito.saturating_add(a.notas_debito);
    let mut nota = None;
    if notas_pedidas > 0 && aceptadas.is_empty() {
        nota = Some("ninguna factura fue aceptada: las notas no se generaron");
    } else if notas_pedidas > 0 {
        let mut notas = Vec::with_capacity(notas_pedidas);
        for i in 0..a.notas_credito {
            let f = aceptadas[i % aceptadas.len()];
            let numero = siguiente_numero(&mut estado, &e.numeracion, ClaseDocumento::NotaCredito)?;
            notas.push(set::nota_credito(&e.emision, i, &numero, f, set::ahora()?)?);
        }
        for i in 0..a.notas_debito {
            let f = aceptadas[(i + a.notas_credito) % aceptadas.len()];
            let numero = siguiente_numero(&mut estado, &e.numeracion, ClaseDocumento::NotaDebito)?;
            notas.push(set::nota_debito(&e.emision, i, &numero, f, set::ahora()?)?);
        }
        let notas = firmar_todos(e, notas, &mut estado).await?;
        let puntos = correr_checklist(e, &notas, &xsd, &cufes).await?;
        salida.escribir_json("checklist-notas.json", &puntos)?;
        if puntos.iter().any(|p| !p.ok) {
            println!("checklist de notas: FALLÓ; las notas no se envían");
            imprimir_checklist(&puntos);
            salida.guardar_estado(&estado)?;
            return Ok(Resultado { codigo: 2 });
        }
        println!("checklist de notas: {} puntos OK", puntos.len());
        resultados.extend(enviar_tanda(e, a, &salida, &mut estado, &notas, test_set_id).await?);
    }

    // Rechazados: se reserva un número nuevo para el reenvío.
    for r in resultados
        .iter_mut()
        .filter(|r| r.estado == EstadoDocumento::Rechazado)
    {
        let clase = match r.clase {
            "factura" => ClaseDocumento::Factura,
            "nota_credito" => ClaseDocumento::NotaCredito,
            _ => ClaseDocumento::NotaDebito,
        };
        r.reenviar_con_numero = Some(siguiente_numero(&mut estado, &e.numeracion, clase)?);
    }
    salida.guardar_estado(&estado)?;

    let cuenta = |x| resultados.iter().filter(|r| r.estado == x).count();
    let resumen = Resumen {
        simulado: e.simulado,
        destino: &destino,
        aceptados: cuenta(EstadoDocumento::Aceptado),
        rechazados: cuenta(EstadoDocumento::Rechazado),
        sin_respuesta: cuenta(EstadoDocumento::SinRespuesta),
        documentos: &resultados,
        nota,
    };
    salida.escribir_json("resumen.json", &resumen)?;
    println!(
        "{:<15} {:<13} {:<14} {:<7} reglas / reenvío",
        "numero", "clase", "estado", "codigo"
    );
    for r in &resultados {
        let mut extra = r.reglas.join(",");
        if let Some(n) = &r.reenviar_con_numero {
            extra = format!("{extra} -> reenviar como {n}");
        }
        println!(
            "{:<15} {:<13} {:<14} {:<7} {}",
            r.numero,
            r.clase,
            format!("{:?}", r.estado).to_lowercase(),
            r.codigo.as_deref().unwrap_or("-"),
            extra
        );
    }
    if let Some(n) = nota {
        println!("{n}");
    }
    println!(
        "aceptados {} / rechazados {} / sin respuesta {}; respuestas en {}",
        resumen.aceptados,
        resumen.rechazados,
        resumen.sin_respuesta,
        salida.raiz().display()
    );
    let todo_ok = resumen.rechazados == 0 && resumen.sin_respuesta == 0 && nota.is_none();
    Ok(Resultado {
        codigo: if todo_ok { 0 } else { 1 },
    })
}

// ---------------------------------------------------------------- numeracion

async fn numeracion(e: &Entorno, a: &ArgsNumeracion) -> Result<Resultado, ErrorCli> {
    let r = e
        .cliente
        .get_numbering_range(&e.nit, &e.nit_proveedor, &e.software_id)
        .await?;
    println!("OperationCode {}: {}", r.codigo_operacion, r.descripcion);
    for x in &r.rangos {
        println!(
            "resolución {} ({}) prefijo {} del {} al {}, vigente {} a {}, clave técnica: {}",
            x.resolucion,
            x.fecha_resolucion,
            x.prefijo,
            x.desde,
            x.hasta,
            x.vigencia_desde,
            x.vigencia_hasta,
            if x.clave_tecnica_rango.is_some() {
                "recibida (no se muestra)"
            } else {
                "no recibida"
            }
        );
    }
    if let Some(ruta) = &a.guardar_clave {
        let n = &e.numeracion;
        let clave = r
            .rangos
            .iter()
            .find(|x| x.prefijo == n.prefijo && x.resolucion == n.resolucion)
            .ok_or_else(|| {
                ErrorCli::Salida(format!(
                    "ningún rango coincide con el prefijo {} y la resolución {} configurados",
                    n.prefijo, n.resolucion
                ))
            })?
            .clave_tecnica_rango
            .as_ref()
            .ok_or_else(|| ErrorCli::Salida("el rango no trae clave técnica".into()))?;
        let mut datos = clave.expose_secret().as_bytes().to_vec();
        datos.push(b'\n');
        let res = crear_archivo_secreto(ruta, &datos);
        zeroize::Zeroize::zeroize(&mut datos);
        res?;
        println!("clave técnica guardada en {} (0600)", ruta.display());
    }
    Ok(Resultado {
        codigo: if r.codigo_operacion == "100" { 0 } else { 1 },
    })
}

// ---------------------------------------------------------------- estado

fn imprimir_respuesta(r: &RespuestaDian) {
    println!(
        "{} StatusCode {} ({}) {}",
        r.clave_documento.as_deref().unwrap_or("-"),
        r.codigo_texto,
        if r.aceptado() {
            "aceptado"
        } else {
            "no aceptado"
        },
        r.descripcion
    );
    for m in &r.errores {
        println!("  {}", m.texto);
    }
}

fn guardar_ar(a: &ArgsEstado, r: &RespuestaDian) -> Result<(), ErrorCli> {
    if let (Some(dir), Some(ar), Some(k)) = (&a.salida, &r.application_response, &r.clave_documento)
    {
        let s = Salida::crear(dir)?;
        let p = s.escribir(&format!("{k}-application-response.xml"), ar)?;
        println!("  ApplicationResponse en {}", p.display());
    }
    Ok(())
}

async fn estado(e: &Entorno, a: &ArgsEstado) -> Result<Resultado, ErrorCli> {
    if a.zip {
        return match e.cliente.get_status_zip(&a.track_id).await? {
            EstadoZip::Procesando => {
                println!("{}: en proceso", a.track_id);
                Ok(Resultado { codigo: 1 })
            }
            EstadoZip::Terminado(v) => {
                for r in &v {
                    imprimir_respuesta(r);
                    guardar_ar(a, r)?;
                }
                Ok(Resultado {
                    codigo: if v.iter().all(RespuestaDian::aceptado) {
                        0
                    } else {
                        1
                    },
                })
            }
        };
    }
    match e.cliente.get_status(&a.track_id).await {
        Ok(r) => {
            imprimir_respuesta(&r);
            guardar_ar(a, &r)?;
            Ok(Resultado { codigo: 0 })
        }
        Err(ErrorDian::Rechazado(r)) => {
            imprimir_respuesta(&r);
            guardar_ar(a, &r)?;
            Ok(Resultado { codigo: 1 })
        }
        Err(ErrorDian::Procesando) => {
            println!("{}: en proceso", a.track_id);
            Ok(Resultado { codigo: 1 })
        }
        Err(x) => Err(x.into()),
    }
}

#[cfg(all(test, feature = "simulado"))]
mod pruebas {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn fallidos(p: &[Punto]) -> Vec<&'static str> {
        p.iter().filter(|x| !x.ok).map(|x| x.punto).collect()
    }

    /// El checklist detecta documentos alterados, notas que referencian
    /// facturas fuera del set y destinos que no son de habilitación.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checklist_rechaza_lo_que_no_cumple() {
        let e = crate::simulado::entorno().await.unwrap();
        let mut estado = EstadoPersistente::default();
        let g = set::factura(&e.emision, 0, "SETP990000000", set::ahora().unwrap()).unwrap();
        let mut docs = firmar_todos(&e, vec![g], &mut estado).await.unwrap();
        let ninguna = HashSet::new();
        let p = correr_checklist(&e, &docs, &Xsd::Omitido, &ninguna)
            .await
            .unwrap();
        assert!(fallidos(&p).is_empty(), "{p:?}");

        // Nota que referencia una factura que no está aceptada en el set.
        let g = set::nota_credito(&e.emision, 0, "NC1", &docs[0], set::ahora().unwrap()).unwrap();
        let notas = firmar_todos(&e, vec![g], &mut estado).await.unwrap();
        let p = correr_checklist(&e, &notas, &Xsd::Omitido, &ninguna)
            .await
            .unwrap();
        assert_eq!(fallidos(&p), vec!["referencia"]);
        let aceptadas: HashSet<String> = [docs[0].doc.cufe().to_owned()].into();
        let p = correr_checklist(&e, &notas, &Xsd::Omitido, &aceptadas)
            .await
            .unwrap();
        assert!(fallidos(&p).is_empty(), "{p:?}");

        // Total alterado después de firmar: CUFE, firma y totales.
        let mut xml = String::from_utf8(docs[0].doc.xml().to_vec()).unwrap();
        let i = xml.find("<cbc:PayableAmount").unwrap();
        let j = i + xml[i..].find('>').unwrap() + 1;
        xml.replace_range(j..=j, "9");
        let nombre = docs[0].doc.nombre().to_owned();
        docs[0].doc = fe_dian::DocumentoFirmado::nuevo(nombre, xml.into_bytes()).unwrap();
        let p = correr_checklist(&e, &docs, &Xsd::Omitido, &ninguna)
            .await
            .unwrap();
        assert_eq!(fallidos(&p), vec!["cufe", "firma", "totales"]);

        // XSD sin la raíz del repositorio: falla (no se omite en silencio).
        let p = correr_checklist(&e, &docs[..1], &Xsd::Xmllint("/no-existe".into()), &ninguna)
            .await
            .unwrap();
        assert!(fallidos(&p).contains(&"xsd"));
        cerrar(e).await;
    }

    /// Rechazo por regla: se informa la regla y se reserva un número nuevo.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rechazados_quedan_marcados_para_reenvio() {
        let e = crate::simulado::entorno().await.unwrap();
        let sim = e
            ._guarda
            .as_ref()
            .and_then(|g| g.downcast_ref::<fe_dian::simulador::Simulador>())
            .unwrap();
        sim.fijar_escenario(fe_dian::simulador::Escenario {
            regla_forzada: Some(("FAJ43b".into(), "Regla forzada".into())),
            ..fe_dian::simulador::Escenario::default()
        });
        let dir = std::env::temp_dir().join(format!("fe-cli-rechazo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = ArgsTestSet {
            facturas: 2,
            notas_credito: 1,
            notas_debito: 0,
            salida: dir.clone(),
            xsd_raiz: None,
            intervalo_ms: 10,
            max_consultas: 5,
            sin_enviar: false,
            reconciliacion_ms: 10,
            reconciliacion_consultas: 5,
        };
        let r = test_set(&e, &a).await.unwrap();
        assert_eq!(r.codigo, 1);
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("resumen.json")).unwrap()).unwrap();
        assert_eq!(v["rechazados"], 2);
        assert_eq!(v["documentos"][0]["reglas"][0], "FAJ43b");
        assert_eq!(v["documentos"][0]["reenviar_con_numero"], "SETP990000002");
        assert_eq!(v["documentos"][1]["reenviar_con_numero"], "SETP990000003");
        assert!(v["nota"].as_str().unwrap().contains("ninguna factura"));
        std::fs::remove_dir_all(&dir).unwrap();
        cerrar(e).await;
    }

    fn args(dir: &std::path::Path) -> ArgsTestSet {
        ArgsTestSet {
            facturas: 1,
            notas_credito: 0,
            notas_debito: 0,
            salida: dir.to_path_buf(),
            xsd_raiz: None,
            intervalo_ms: 10,
            max_consultas: 5,
            sin_enviar: false,
            reconciliacion_ms: 10,
            reconciliacion_consultas: 10,
        }
    }

    fn simulador(e: &Entorno) -> &fe_dian::simulador::Simulador {
        e._guarda
            .as_ref()
            .and_then(|g| g.downcast_ref::<fe_dian::simulador::Simulador>())
            .unwrap()
    }

    fn temporal(nombre: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("fe-cli-{nombre}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Lote que llega con la respuesta perdida y GetStatus en 90 un rato:
    /// no se reenvía y la reconciliación por CUFE da el resultado.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lote_incierto_se_reconcilia_sin_reenviar() {
        let e = crate::simulado::entorno().await.unwrap();
        simulador(&e).fijar_escenario(fe_dian::simulador::Escenario {
            timeouts: 1,
            procesar_en_timeout: true,
            espera_timeout: Duration::from_secs(4),
            get_status_no_encontrado: 3,
            ..fe_dian::simulador::Escenario::default()
        });
        let dir = temporal("incierto");
        let r = test_set(&e, &args(&dir)).await.unwrap();
        assert_eq!(r.codigo, 0);
        assert_eq!(simulador(&e).conteo(fe_dian::Metodo::SendTestSetAsync), 1);
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("resumen.json")).unwrap()).unwrap();
        assert_eq!(v["aceptados"], 1);
        let lotes: Vec<_> = std::fs::read_dir(dir.join("lotes")).unwrap().collect();
        let l: serde_json::Value =
            serde_json::from_slice(&std::fs::read(lotes[0].as_ref().unwrap().path()).unwrap())
                .unwrap();
        assert_eq!(l["envio_incierto"], true);
        std::fs::remove_dir_all(&dir).unwrap();
        cerrar(e).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sin_enviar_reserva_los_numeros() {
        let e = crate::simulado::entorno().await.unwrap();
        let dir = temporal("sin-enviar");
        let mut a = args(&dir);
        a.facturas = 2;
        a.sin_enviar = true;
        assert_eq!(test_set(&e, &a).await.unwrap().codigo, 0);
        let est = Salida::crear(&dir).unwrap().estado().unwrap();
        assert_eq!(est.siguiente_factura, Some(990_000_002));
        assert_eq!(simulador(&e).solicitudes(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
        cerrar(e).await;
    }

    /// `--guardar-clave` elige el rango por prefijo y resolución.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guardar_clave_del_rango_configurado() {
        let mut e = crate::simulado::entorno().await.unwrap();
        let dir = temporal("clave");
        std::fs::create_dir_all(&dir).unwrap();
        let ruta = dir.join("clave.txt");
        let a = ArgsNumeracion {
            guardar_clave: Some(ruta.clone()),
        };
        assert_eq!(numeracion(&e, &a).await.unwrap().codigo, 0);
        assert!(!std::fs::read(&ruta).unwrap().is_empty());
        e.numeracion.prefijo = "OTRO".into();
        let a = ArgsNumeracion {
            guardar_clave: Some(dir.join("otra.txt")),
        };
        assert!(matches!(numeracion(&e, &a).await, Err(ErrorCli::Salida(_))));
        assert!(!dir.join("otra.txt").exists());
        std::fs::remove_dir_all(&dir).unwrap();
        cerrar(e).await;
    }

    #[test]
    fn numeros_y_reenvio() {
        let n = ConfigNumeracion {
            resolucion: "1".into(),
            prefijo: "SETP".into(),
            desde: 10,
            hasta: 11,
            vigencia_desde: time::macros::date!(2019 - 01 - 19),
            vigencia_hasta: time::macros::date!(2030 - 01 - 19),
        };
        let mut e = EstadoPersistente::default();
        let f = |e: &mut EstadoPersistente, c| siguiente_numero(e, &n, c);
        assert_eq!(f(&mut e, ClaseDocumento::Factura).unwrap(), "SETP10");
        assert_eq!(f(&mut e, ClaseDocumento::NotaCredito).unwrap(), "NC1");
        assert_eq!(f(&mut e, ClaseDocumento::NotaCredito).unwrap(), "NC2");
        assert_eq!(f(&mut e, ClaseDocumento::NotaDebito).unwrap(), "ND1");
        assert_eq!(f(&mut e, ClaseDocumento::Factura).unwrap(), "SETP11");
        assert!(f(&mut e, ClaseDocumento::Factura).is_err(), "rango agotado");
    }
}
