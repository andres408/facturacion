-- Administración de rangos (`fe-api admin`).
--
-- Las migraciones hasta 20261224000003 son inmutables.

-- 1. Otra resolución puede autorizar un rango que empieza en el mismo número
--    que uno anterior (p. ej. los números que sobraron). Que dos rangos no
--    repartan los mismos números lo comprueba `fe_store::admin` al registrar y
--    al activar; `documentos` sigue impidiendo números repetidos.
ALTER TABLE rangos_numeracion
    DROP CONSTRAINT rangos_numeracion_emisor_id_clase_prefijo_desde_key,
    ADD CONSTRAINT rangos_resolucion_unica
        UNIQUE NULLS NOT DISTINCT (emisor_id, clase, prefijo, desde, resolucion);

-- 2. Cuándo pasó el emisor de pruebas a producción (nulo: nunca). Lo anterior
--    es de habilitación: sus rangos de factura no se reactivan y sus facturas
--    no se referencian en notas.
ALTER TABLE emisores ADD COLUMN produccion_desde timestamptz;
