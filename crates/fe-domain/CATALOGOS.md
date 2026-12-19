# Catálogos DIAN en `fe-domain`

<!-- @generated por scripts/generar-catalogos.py. NO EDITAR A MANO. -->

Fuente: Caja de herramientas DIAN v1.9 (v2026-2) en `docs/dian/caja/`.
Regenerar con `python3 -I scripts/generar-catalogos.py` desde la raíz.
La prueba `catalogos::pruebas::sha256_de_fuentes` falla si un `.gc` o `.xlsx`
cambió sin regenerar.

## Regla de precedencia

Cuando el genericode (`Listas de valores/*.gc`) y la tabla del anexo
(`Tablas referenciadas/*.xlsx`) difieren, **manda el `.xlsx`**: es la tabla
publicada con el anexo 1.9. Los códigos numéricos que Excel guarda como número
se normalizan con ceros a la izquierda (departamentos a 2 dígitos, `05`;
municipios a 5, `05001`; unidades como en el `.gc`, `04`).

## Catálogos como `enum` (`src/catalogos/mod.rs`)

Escritos a mano desde el `.xlsx` (y el PDF del anexo), con `TryFrom<&str>` y
`as_code()`:

| Catálogo | Tabla | Diferencias con el `.gc` |
| --- | --- | --- |
| Tipo de documento de identificación | §13.2.1 | El `.gc` no trae `10` (certificado de nacido vivo), `47` (PEP) ni `48` (PPT). |
| Tipo de organización | §13.2.3 | Ninguna (`1`, `2`). |
| Responsabilidades fiscales | §13.2.6.1 | El `.gc` trae `ZZ` y no trae `O-48`, `O-49` ni `R-99-PN`; se usa el `.xlsx`. |
| Tributos | §13.2.2 | El `.gc` llama `ReteFuente` al `06` (xlsx: `ReteRenta`), trae `08 ReteCREE` (xlsx: `08 IC Porcentual`) y no trae `30`, `32`-`36`. |
| `InvoiceTypeCode` | §13.1.3 | El `.xlsx` agrega `96` (eventos), que no es tipo de factura y no se modela. |
| `CustomizationID` de factura | §13.1.5.1 | El `.gc` trae `13` (Cambiario) y no `14`, `15`, `16`; se usa el `.xlsx`. |
| `CustomizationID` de NC / ND | §13.1.5.2-3 | El `.gc` trae `23`/`33` (Decreto 2242, v1); el `.xlsx` solo `20`, `22` / `30`, `32`. |
| Forma de pago | §13.3.4.1 | Ninguna (`1`, `2`). |
| Códigos de descuento y cargo | §13.3.8 | El `.gc` solo trae `00`, `01`; el `.xlsx` agrega los cargos `02`, `03` (propinas). |
| Concepto de NC | §13.2.4 | El `.gc` trae `5 Otros` y no `6`; el `.xlsx` trae `5 Descuento comercial por pronto pago` y `6 Descuento comercial por volumen de ventas`. |
| Concepto de ND | §13.2.5 | Ninguna (`1`-`4`). |
| Precio de referencia | §13.3.10 | El `.gc` usa `01`-`03`; el `.xlsx`, `1`-`3` (Excel). Se emite `01`-`03` (como en los XML de ejemplo) y se acepta `1`-`3` al leer. |

## Tablas generadas (`src/catalogos/generado/`)

| Tabla | Módulo | Códigos | Solo en `.gc` (descartados) | Solo en `.xlsx` (agregados) |
| --- | --- | --- | --- | --- |
| Unidades de cantidad (`@unitCode`, §13.3.6) | `unidades` | 1080 | 10 | 0 |
| Municipios DANE (`CityName`/`ID`, §13.4.3) | `municipios` | 1124 | 0 | 2 |
| Departamentos (`CountrySubentityCode`, §13.4.2) | `departamentos` | 33 | 0 | 0 |
| Monedas ISO 4217 (`@currencyID`, §13.3.3) | `monedas` | 179 | 1 | 1 |
| Países ISO 3166-1 alfa-2 (`IdentificationCode`, §13.4.1) | `paises` | 249 | 0 | 0 |
| Medios de pago (`PaymentMeansCode`, §13.3.4.2) | `medios_pago` | 76 | 0 | 0 |

### `unidades`

- `.gc`: `docs/dian/caja/Listas de valores/UnidadesMedida-2.1.gc` (SHA-256 `1eaddf034a906ef137793e97414fdd953730e4f541cc862d1d63505c2df7acbe`), 1090 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.3.6 Unidades de Cantidad @unitCode.xlsx` (SHA-256 `64600b5f43e79b80e41f1b23f2f906e316b47e2aa8325a24f0fcbfc962656770`), 1080 códigos.
- Solo en `.gc` (no se aceptan): `1ª` (milla de coche), `2ª` (radianes por segundo), `4ª` (bobina), `4º` (microfarad), `5ª` (barril por minuto), `COMO` (surtido), `G K` (gramo por kilogramo), `Pi` (tono), `SÍ` (montaje), `ÉL` (centésima de quilate).
- Solo en `.xlsx` (se aceptan): ninguno.
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 8.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): `ONZ`, `PD`, `SO`.
- Celdas de código del `.xlsx` que no cumplen `^[0-9A-Z]{1,3}$` (descartadas): `1ª`, `2ª`, `4ª`, `4º`, `5ª`, `Pi`, `COMO`, `SÍ`, `G K`, `ÉL`.
- Los códigos descartados vienen así en el `.gc` y en el `.xlsx`: son traducciones automáticas de códigos UN/ECE Rec. 20 (probablemente `1A`, `2A`, `4A`, `4O`, `5A`, `PI`, `AS`, `GK`, `HE`; `SÍ` = montaje, sin equivalente seguro). No se aceptan ni las formas corruptas ni las probables originales hasta que la DIAN publique la tabla corregida.

### `municipios`

- `.gc`: `docs/dian/caja/Listas de valores/Municipio-2.1.gc` (SHA-256 `4df65e4e6775acc687fa94e7d9498d04fe613d41da8b98c87f36e1604d702c20`), 1122 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.4.3 Municipios-CityName.xlsx` (SHA-256 `8ec83735c37dd89f45b1797f3e75c721683bac85038aa08569c5b61f98314e3b`), 1124 códigos.
- Solo en `.gc` (no se aceptan): ninguno.
- Solo en `.xlsx` (se aceptan): `27086` (BÉLEN DE BAJIRA), `27493` (NUEVO BÉLEN DE BAJIRA).
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 37.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): `05861`.
- Celdas de código del `.xlsx` que no cumplen `^[0-9]{5}$` (descartadas): ninguno.

### `departamentos`

- `.gc`: `docs/dian/caja/Listas de valores/Departamentos-2.1.gc` (SHA-256 `7a1834ee58640adeaa37f2c06e718374b81adece9fc2d925d1638f3ffc16df98`), 33 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.4.2 Departamentos ISO 3166-2CO CountrySubentity, CountrySubentityCode.xlsx` (SHA-256 `87b665bf5c727e6d5ef461ef98a6ced36702d861184c5421f3401ef63159eabf`), 33 códigos.
- Solo en `.gc` (no se aceptan): ninguno.
- Solo en `.xlsx` (se aceptan): ninguno.
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 0.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): ninguno.
- Celdas de código del `.xlsx` que no cumplen `^[0-9]{2}$` (descartadas): ninguno.

### `monedas`

- `.gc`: `docs/dian/caja/Listas de valores/TipoMoneda-2.1.gc` (SHA-256 `7739b13fd0962ff544b81e00f01865c0a1e228e4c6bbb60c2c70a62f683050bd`), 179 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.3.3 Moneda (ISO 4217) @currencyID1.xlsx` (SHA-256 `daeb0017dbda8a3d4e1d0e38a8d80e862226063e13878f60c5d026cd80a561fd`), 179 códigos.
- Solo en `.gc` (no se aceptan): `VES7` (Bolívar soberano).
- Solo en `.xlsx` (se aceptan): `VES` (Bolívar soberano).
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 0.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): ninguno.
- Celdas de código del `.xlsx` que no cumplen `^[A-Z]{3}$` (descartadas): ninguno.

### `paises`

- `.gc`: `docs/dian/caja/Listas de valores/Paises-2.1.gc` (SHA-256 `ab5928e3b42c9ec05ab00eb2c3aa18b6cb6d756ba03c87a3ccf860fa1b694b42`), 249 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.4.1 Países (ISO 3166-1) IdentificationCode.xlsx` (SHA-256 `0447c2863369f9067547606df8bfe62a44096e0f8e7ba0338662d61a0dc79e39`), 249 códigos.
- Solo en `.gc` (no se aceptan): ninguno.
- Solo en `.xlsx` (se aceptan): ninguno.
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 0.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): ninguno.
- Celdas de código del `.xlsx` que no cumplen `^[A-Z]{2}$` (descartadas): ninguno.

### `medios_pago`

- `.gc`: `docs/dian/caja/Listas de valores/MediosPago-2.1.gc` (SHA-256 `3ece6014d07c863c69da47065d62dd3b10c62fb8bfd8bbba8e9743bd8966373a`), 76 códigos.
- `.xlsx`: `docs/dian/caja/Anexo técnico/Tablas referenciadas/13.3.4.2 Medios de Pago PaymentMeansCode.xlsx` (SHA-256 `c085486ff9b939d97e72276a4323126f8c462f74f6f7b3aca1ea3fc1b9f291e1`), 76 códigos.
- Solo en `.gc` (no se aceptan): ninguno.
- Solo en `.xlsx` (se aceptan): ninguno.
- Códigos comunes con nombre distinto (se usa el del `.xlsx`): 0.
- Códigos repetidos en el `.xlsx` (se conserva la primera fila): ninguno.
- Celdas de código del `.xlsx` que no cumplen `^([0-9]{1,2}|ZZZ)$` (descartadas): ninguno.
