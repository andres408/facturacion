#!/usr/bin/env python3
"""Genera las tablas de catálogos DIAN de `fe-domain` desde la Caja de herramientas.

Uso (desde la raíz del repositorio; `-I` aísla el intérprete):

    python3 -I scripts/generar-catalogos.py           # escribe los archivos
    python3 -I scripts/generar-catalogos.py --check   # falla si hay cambios

Lee los genericode (`docs/dian/caja/Listas de valores/*.gc`) y las tablas
referenciadas del anexo (`docs/dian/caja/Anexo técnico/Tablas referenciadas/*.xlsx`).
Cuando ambas fuentes difieren manda el `.xlsx` (tabla publicada con el anexo
1.9); las diferencias se documentan en `crates/fe-domain/CATALOGOS.md`.

Escribe:
- `crates/fe-domain/src/catalogos/generado/<tabla>.rs`: `static CODIGOS: [&str; N]`
  ordenado (búsqueda binaria) y `static NOMBRES: [&str; N]` alineado, con la
  fuente y el SHA-256 de cada archivo en la cabecera y en constantes (una
  prueba de Rust recalcula el SHA-256 y falla si la fuente cambió sin regenerar).
- `crates/fe-domain/src/catalogos/generado/mod.rs`
- `crates/fe-domain/CATALOGOS.md`

Solo usa la biblioteca estándar. Los archivos de la DIAN se tratan como datos:
`xml.etree` no resuelve entidades externas ni DTD externos.
"""

from __future__ import annotations

import hashlib
import re
import sys
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
CAJA = RAIZ / "docs" / "dian" / "caja"
GC_DIR = CAJA / "Listas de valores"
XLSX_DIR = CAJA / "Anexo técnico" / "Tablas referenciadas"
SALIDA = RAIZ / "crates" / "fe-domain" / "src" / "catalogos" / "generado"
DOC = RAIZ / "crates" / "fe-domain" / "CATALOGOS.md"

NS_XLSX = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"

# Códigos que aparecen más de una vez en el xlsx, por módulo.
REPETIDOS: dict[str, list[str]] = {}
# Celdas de la columna de código que no cumplen el patrón, por módulo.
RECHAZADOS: dict[str, list[str]] = {}


@dataclass
class Tabla:
    """Configuración de una tabla generada."""

    modulo: str
    titulo: str
    gc: str
    xlsx: str
    cabecera_codigo: str
    cabecera_nombre: str
    patron: str
    # Ancho con ceros a la izquierda para códigos numéricos del xlsx (Excel
    # guarda "05" como el número 5). 0 = sin relleno.
    ancho_numerico: int = 0
    # Códigos con relleno a 2 solo si el .gc los trae así (unidades UN/ECE).
    relleno_segun_gc: bool = False
    notas: list[str] = field(default_factory=list)


TABLAS = [
    Tabla(
        modulo="unidades",
        titulo="Unidades de cantidad (`@unitCode`, §13.3.6)",
        gc="UnidadesMedida-2.1.gc",
        xlsx="13.3.6 Unidades de Cantidad @unitCode.xlsx",
        cabecera_codigo="Código",
        cabecera_nombre="Descripción",
        patron=r"^[0-9A-Z]{1,3}$",
        relleno_segun_gc=True,
        notas=[
            "Los códigos descartados vienen así en el `.gc` y en el `.xlsx`: son "
            "traducciones automáticas de códigos UN/ECE Rec. 20 (probablemente "
            "`1A`, `2A`, `4A`, `4O`, `5A`, `PI`, `AS`, `GK`, `HE`; `SÍ` = montaje, "
            "sin equivalente seguro). No se aceptan ni las formas corruptas ni las "
            "probables originales hasta que la DIAN publique la tabla corregida.",
        ],
    ),
    Tabla(
        modulo="municipios",
        titulo="Municipios DANE (`CityName`/`ID`, §13.4.3)",
        gc="Municipio-2.1.gc",
        xlsx="13.4.3 Municipios-CityName.xlsx",
        cabecera_codigo="Código Municipio",
        cabecera_nombre="Nombre Municipio",
        patron=r"^[0-9]{5}$",
        ancho_numerico=5,
    ),
    Tabla(
        modulo="departamentos",
        titulo="Departamentos (`CountrySubentityCode`, §13.4.2)",
        gc="Departamentos-2.1.gc",
        xlsx="13.4.2 Departamentos ISO 3166-2CO CountrySubentity, CountrySubentityCode.xlsx",
        cabecera_codigo="Código",
        cabecera_nombre="Nombre",
        patron=r"^[0-9]{2}$",
        ancho_numerico=2,
    ),
    Tabla(
        modulo="monedas",
        titulo="Monedas ISO 4217 (`@currencyID`, §13.3.3)",
        gc="TipoMoneda-2.1.gc",
        xlsx="13.3.3 Moneda (ISO 4217) @currencyID1.xlsx",
        cabecera_codigo="Código",
        cabecera_nombre="Divisa",
        patron=r"^[A-Z]{3}$",
    ),
    Tabla(
        modulo="paises",
        titulo="Países ISO 3166-1 alfa-2 (`IdentificationCode`, §13.4.1)",
        gc="Paises-2.1.gc",
        xlsx="13.4.1 Países (ISO 3166-1) IdentificationCode.xlsx",
        cabecera_codigo="Código alfa-2",
        cabecera_nombre="Nombre común",
        patron=r"^[A-Z]{2}$",
    ),
    Tabla(
        modulo="medios_pago",
        titulo="Medios de pago (`PaymentMeansCode`, §13.3.4.2)",
        gc="MediosPago-2.1.gc",
        xlsx="13.3.4.2 Medios de Pago PaymentMeansCode.xlsx",
        cabecera_codigo="Código",
        cabecera_nombre="Medio",
        patron=r"^([0-9]{1,2}|ZZZ)$",
    ),
]


def sha256(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def relativa(ruta: Path) -> str:
    return ruta.relative_to(RAIZ).as_posix()


def leer_gc(ruta: Path) -> dict[str, str]:
    raiz = ET.parse(ruta).getroot()
    filas: dict[str, str] = {}
    for fila in raiz.iter("Row"):
        valores = {
            v.get("ColumnRef"): (v.findtext("SimpleValue") or "").strip()
            for v in fila.findall("Value")
        }
        codigo = valores.get("code", "")
        if codigo:
            filas[codigo] = " ".join(valores.get("name", "").split())
    return filas


def columna(ref: str) -> str:
    return re.sub(r"\d+", "", ref)


def leer_xlsx(ruta: Path) -> list[dict[str, str]]:
    """Devuelve las filas de la primera hoja como {columna: texto}."""
    with zipfile.ZipFile(ruta) as z:
        compartidas: list[str] = []
        if "xl/sharedStrings.xml" in z.namelist():
            for si in ET.fromstring(z.read("xl/sharedStrings.xml")).findall(NS_XLSX + "si"):
                compartidas.append("".join(t.text or "" for t in si.iter(NS_XLSX + "t")))
        hoja = ET.fromstring(z.read("xl/worksheets/sheet1.xml"))
    filas = []
    for fila in hoja.iter(NS_XLSX + "row"):
        celdas: dict[str, str] = {}
        for c in fila.findall(NS_XLSX + "c"):
            v = c.find(NS_XLSX + "v")
            tipo = c.get("t")
            if tipo == "s" and v is not None:
                texto = compartidas[int(v.text or "0")]
            elif tipo == "inlineStr":
                texto = "".join(t.text or "" for t in c.iter(NS_XLSX + "t"))
            else:
                texto = v.text if v is not None and v.text else ""
                # Excel guarda enteros como "5" o "5.0".
                if re.fullmatch(r"\d+\.0", texto):
                    texto = texto[:-2]
            texto = " ".join(texto.split())
            if texto:
                celdas[columna(c.get("r", ""))] = texto
        if celdas:
            filas.append(celdas)
    return filas


def codigos_xlsx(tabla: Tabla, gc: dict[str, str]) -> dict[str, str]:
    filas = leer_xlsx(XLSX_DIR / tabla.xlsx)
    cab_cod: list[str] = []
    cab_nom: list[str] = []
    inicio = None
    for i, fila in enumerate(filas):
        cods = [c for c, t in fila.items() if t == tabla.cabecera_codigo]
        noms = [c for c, t in fila.items() if t == tabla.cabecera_nombre]
        if cods:
            cab_cod, cab_nom, inicio = sorted(cods, key=orden_col), sorted(noms, key=orden_col), i
            break
    if inicio is None or len(cab_cod) != len(cab_nom):
        raise SystemExit(f"{tabla.xlsx}: no se encontró la cabecera '{tabla.cabecera_codigo}'")
    patron = re.compile(tabla.patron)
    salida: dict[str, str] = {}
    for fila in filas[inicio + 1 :]:
        for cc, cn in zip(cab_cod, cab_nom):
            codigo = fila.get(cc, "")
            if not codigo:
                continue
            if tabla.ancho_numerico and codigo.isdigit():
                codigo = codigo.zfill(tabla.ancho_numerico)
            if tabla.relleno_segun_gc and codigo.isdigit() and codigo not in gc:
                relleno = codigo.zfill(2)
                if relleno in gc:
                    codigo = relleno
            if not patron.match(codigo):
                RECHAZADOS.setdefault(tabla.modulo, []).append(codigo)
                continue
            if codigo in salida:
                # La DIAN repite algunos códigos (p. ej. ONZ); se conserva el
                # primero y se documenta.
                REPETIDOS.setdefault(tabla.modulo, []).append(codigo)
                continue
            salida[codigo] = fila.get(cn, "")
    return salida


def orden_col(c: str) -> tuple[int, str]:
    return (len(c), c)


def literal(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def generar_rs(tabla: Tabla, codigos: dict[str, str], sha_gc: str, sha_xlsx: str) -> str:
    orden = sorted(codigos)
    n = len(orden)
    gc_rel = relativa(GC_DIR / tabla.gc)
    xlsx_rel = relativa(XLSX_DIR / tabla.xlsx)
    lineas = [
        "// @generated por scripts/generar-catalogos.py. NO EDITAR A MANO.",
        f"// Fuente (genericode): {gc_rel}",
        f"// SHA-256: {sha_gc}",
        f"// Fuente autoritativa (xlsx del anexo): {xlsx_rel}",
        f"// SHA-256: {sha_xlsx}",
        f"//! {tabla.titulo}: {n} códigos.",
        "",
        "/// Ruta del genericode, relativa a la raíz del repositorio.",
        "#[cfg(test)]",
        f"pub(crate) const FUENTE_GC: &str = {literal(gc_rel)};",
        "/// SHA-256 del genericode con el que se generó este archivo.",
        "#[cfg(test)]",
        f'pub(crate) const SHA256_GC: &str = "{sha_gc}";',
        "/// Ruta de la tabla xlsx del anexo, relativa a la raíz del repositorio.",
        "#[cfg(test)]",
        f"pub(crate) const FUENTE_XLSX: &str = {literal(xlsx_rel)};",
        "/// SHA-256 de la tabla xlsx con la que se generó este archivo.",
        "#[cfg(test)]",
        f'pub(crate) const SHA256_XLSX: &str = "{sha_xlsx}";',
        "",
        "/// Códigos válidos, ordenados para `binary_search`.",
        f"pub(crate) static CODIGOS: [&str; {n}] = [",
    ]
    lineas += [f"    {literal(c)}," for c in orden]
    lineas += [
        "];",
        "",
        "/// Nombres oficiales, alineados con `CODIGOS`.",
        f"pub(crate) static NOMBRES: [&str; {n}] = [",
    ]
    lineas += [f"    {literal(codigos[c])}," for c in orden]
    lineas += ["];", ""]
    return "\n".join(lineas)


def generar_mod() -> str:
    lineas = [
        "// @generated por scripts/generar-catalogos.py. NO EDITAR A MANO.",
        "//! Tablas de códigos generadas desde la Caja de herramientas DIAN.",
        "",
    ]
    for t in TABLAS:
        lineas.append("#[rustfmt::skip]")
        lineas.append(f"pub(crate) mod {t.modulo};")
    lineas.append("")
    return "\n".join(lineas)


def lista(cods: list[str], nombres: dict[str, str]) -> str:
    if not cods:
        return "ninguno"
    return ", ".join(f"`{c}` ({nombres.get(c, '')})" if nombres.get(c) else f"`{c}`" for c in cods)


def generar_doc(resultados: list[tuple[Tabla, dict, dict, str, str]]) -> str:
    l = [
        "# Catálogos DIAN en `fe-domain`",
        "",
        "<!-- @generated por scripts/generar-catalogos.py. NO EDITAR A MANO. -->",
        "",
        "Fuente: Caja de herramientas DIAN v1.9 (v2026-2) en `docs/dian/caja/`.",
        "Regenerar con `python3 -I scripts/generar-catalogos.py` desde la raíz.",
        "La prueba `catalogos::pruebas::sha256_de_fuentes` falla si un `.gc` o `.xlsx`",
        "cambió sin regenerar.",
        "",
        "## Regla de precedencia",
        "",
        "Cuando el genericode (`Listas de valores/*.gc`) y la tabla del anexo",
        "(`Tablas referenciadas/*.xlsx`) difieren, **manda el `.xlsx`**: es la tabla",
        "publicada con el anexo 1.9. Los códigos numéricos que Excel guarda como número",
        "se normalizan con ceros a la izquierda (departamentos a 2 dígitos, `05`;",
        "municipios a 5, `05001`; unidades como en el `.gc`, `04`).",
        "",
        "## Catálogos como `enum` (`src/catalogos/mod.rs`)",
        "",
        "Escritos a mano desde el `.xlsx` (y el PDF del anexo), con `TryFrom<&str>` y",
        "`as_code()`:",
        "",
        "| Catálogo | Tabla | Diferencias con el `.gc` |",
        "| --- | --- | --- |",
        "| Tipo de documento de identificación | §13.2.1 | El `.gc` no trae `10` (certificado de nacido vivo), `47` (PEP) ni `48` (PPT). |",
        "| Tipo de organización | §13.2.3 | Ninguna (`1`, `2`). |",
        "| Responsabilidades fiscales | §13.2.6.1 | El `.gc` trae `ZZ` y no trae `O-48`, `O-49` ni `R-99-PN`; se usa el `.xlsx`. |",
        "| Tributos | §13.2.2 | El `.gc` llama `ReteFuente` al `06` (xlsx: `ReteRenta`), trae `08 ReteCREE` (xlsx: `08 IC Porcentual`) y no trae `30`, `32`-`36`. |",
        "| `InvoiceTypeCode` | §13.1.3 | El `.xlsx` agrega `96` (eventos), que no es tipo de factura y no se modela. |",
        "| `CustomizationID` de factura | §13.1.5.1 | El `.gc` trae `13` (Cambiario) y no `14`, `15`, `16`; se usa el `.xlsx`. |",
        "| `CustomizationID` de NC / ND | §13.1.5.2-3 | El `.gc` trae `23`/`33` (Decreto 2242, v1); el `.xlsx` solo `20`, `22` / `30`, `32`. |",
        "| Forma de pago | §13.3.4.1 | Ninguna (`1`, `2`). |",
        "| Códigos de descuento y cargo | §13.3.8 | El `.gc` solo trae `00`, `01`; el `.xlsx` agrega los cargos `02`, `03` (propinas). |",
        "| Concepto de NC | §13.2.4 | El `.gc` trae `5 Otros` y no `6`; el `.xlsx` trae `5 Descuento comercial por pronto pago` y `6 Descuento comercial por volumen de ventas`. |",
        "| Concepto de ND | §13.2.5 | Ninguna (`1`-`4`). |",
        "| Precio de referencia | §13.3.10 | El `.gc` usa `01`-`03`; el `.xlsx`, `1`-`3` (Excel). Se emite `01`-`03` (como en los XML de ejemplo) y se acepta `1`-`3` al leer. |",
        "",
        "## Tablas generadas (`src/catalogos/generado/`)",
        "",
        "| Tabla | Módulo | Códigos | Solo en `.gc` (descartados) | Solo en `.xlsx` (agregados) |",
        "| --- | --- | --- | --- | --- |",
    ]
    detalles = []
    for t, gc, xl, sha_gc, sha_xlsx in resultados:
        solo_gc = sorted(set(gc) - set(xl))
        solo_xl = sorted(set(xl) - set(gc))
        l.append(
            f"| {t.titulo} | `{t.modulo}` | {len(xl)} | {len(solo_gc)} | {len(solo_xl)} |"
        )
        nombres_dif = [
            c for c in sorted(set(gc) & set(xl))
            if gc[c].casefold() != xl[c].casefold()
        ]
        detalles += [
            f"### `{t.modulo}`",
            "",
            f"- `.gc`: `{relativa(GC_DIR / t.gc)}` (SHA-256 `{sha_gc}`), {len(gc)} códigos.",
            f"- `.xlsx`: `{relativa(XLSX_DIR / t.xlsx)}` (SHA-256 `{sha_xlsx}`), {len(xl)} códigos.",
            f"- Solo en `.gc` (no se aceptan): {lista(solo_gc, gc)}.",
            f"- Solo en `.xlsx` (se aceptan): {lista(solo_xl, xl)}.",
            f"- Códigos comunes con nombre distinto (se usa el del `.xlsx`): {len(nombres_dif)}.",
            f"- Códigos repetidos en el `.xlsx` (se conserva la primera fila): {lista(REPETIDOS.get(t.modulo, []), {})}.",
            f"- Celdas de código del `.xlsx` que no cumplen `{t.patron}` (descartadas): {lista(RECHAZADOS.get(t.modulo, []), {})}.",
            *[f"- {n}" for n in t.notas],
            "",
        ]
    l += ["", *detalles]
    return "\n".join(l)


def main() -> int:
    comprobar = "--check" in sys.argv[1:]
    archivos: dict[Path, str] = {}
    resultados = []
    for t in TABLAS:
        gc_path = GC_DIR / t.gc
        xlsx_path = XLSX_DIR / t.xlsx
        gc = leer_gc(gc_path)
        xl = codigos_xlsx(t, gc)
        if not xl:
            raise SystemExit(f"{t.xlsx}: tabla vacía")
        sha_gc, sha_xlsx = sha256(gc_path), sha256(xlsx_path)
        archivos[SALIDA / f"{t.modulo}.rs"] = generar_rs(t, xl, sha_gc, sha_xlsx)
        resultados.append((t, gc, xl, sha_gc, sha_xlsx))
    archivos[SALIDA / "mod.rs"] = generar_mod()
    archivos[DOC] = generar_doc(resultados)

    distintos = [p for p, c in archivos.items() if not p.exists() or p.read_text("utf-8") != c]
    if comprobar:
        for p in distintos:
            print(f"desactualizado: {relativa(p)}", file=sys.stderr)
        return 1 if distintos else 0
    SALIDA.mkdir(parents=True, exist_ok=True)
    for p in distintos:
        p.write_text(archivos[p], "utf-8")
        print(f"escrito: {relativa(p)}")
    for t, gc, xl, _, _ in resultados:
        print(f"{t.modulo}: {len(xl)} códigos (gc {len(gc)}; solo gc {len(set(gc) - set(xl))}; solo xlsx {len(set(xl) - set(gc))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
