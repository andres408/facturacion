-- Fase 6, parte B (rendimiento): el XML firmado se guarda en Postgres dentro
-- de la transacción de emisión y el worker lo sube después a MinIO.
--
-- Las migraciones 20261219000001 a 20261223000001 son inmutables: todo
-- cambio de esquema va aquí o en posteriores.
--
-- Antes, la emisión subía el XML a MinIO con el rango de numeración tomado
-- (FOR UPDATE) y antes del COMMIT: un PUT lento alargaba el bloqueo de todo
-- el emisor, y un COMMIT fallido después del PUT dejaba un objeto huérfano
-- en el almacén WORM. Ahora:
--
-- - La emisión inserta el artefacto con `contenido` (bytes del XML) y
--   `subido_en` NULL, en la misma transacción que el documento: sin huecos,
--   sin huérfanos, y el almacén caído ya no impide emitir.
-- - El worker reclama los pendientes (`FOR UPDATE SKIP LOCKED` + lease en
--   `subida_reclamada_hasta`), verifica el SHA-256 de `contenido`, sube con
--   `If-None-Match: *` (idempotente: el mismo contenido ya subido es éxito;
--   otro contenido es error) y marca `subido_en`. Por defecto libera
--   `contenido` (NULL) tras confirmar la subida (FE_WORKER_LIBERAR_XML).
-- - Lectores (API `GET /xml`, envío a la DIAN): desde `contenido` si todavía
--   está en la base, si no desde MinIO; siempre verificado contra `sha256`.
--
-- Los artefactos que genera el worker (PDF, AttachedDocument, ...) se siguen
-- subiendo antes de registrarse: `subido_en` toma `now()` por defecto.

ALTER TABLE artefactos
    ADD COLUMN contenido               bytea,
    ADD COLUMN subido_en               timestamptz,
    ADD COLUMN subida_reclamada_hasta  timestamptz,
    ADD COLUMN subida_intentos         integer NOT NULL DEFAULT 0 CHECK (subida_intentos >= 0),
    ADD COLUMN subida_ultimo_error     text CHECK (length(subida_ultimo_error) <= 200);

-- Todo lo existente ya está en el almacén.
UPDATE artefactos SET subido_en = creado_en;
ALTER TABLE artefactos ALTER COLUMN subido_en SET DEFAULT now();

-- El XML comprime bien y lz4 es barato en CPU dentro de la transacción.
ALTER TABLE artefactos ALTER COLUMN contenido SET COMPRESSION lz4;

-- Un artefacto pendiente de subir siempre tiene sus bytes, y son los del
-- registro.
ALTER TABLE artefactos ADD CONSTRAINT artefactos_pendiente_con_contenido
    CHECK (subido_en IS NOT NULL OR contenido IS NOT NULL);
ALTER TABLE artefactos ADD CONSTRAINT artefactos_contenido_tamano
    CHECK (contenido IS NULL OR octet_length(contenido) = tamano);

-- Pendientes en orden de creación (reclamo del worker y conciliación).
CREATE INDEX artefactos_pendientes_subir ON artefactos (creado_en) WHERE subido_en IS NULL;

-- WORM también en la base: lo único que cambia es el estado de la subida.
-- `subido_en` pasa una sola vez de NULL a un valor; `contenido` solo puede
-- liberarse (NULL) y solo después de subido.
CREATE FUNCTION artefactos_controlar_cambio() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.documento_id IS DISTINCT FROM OLD.documento_id
       OR NEW.tipo IS DISTINCT FROM OLD.tipo
       OR NEW.llave_objeto IS DISTINCT FROM OLD.llave_objeto
       OR NEW.sha256 IS DISTINCT FROM OLD.sha256
       OR NEW.tamano IS DISTINCT FROM OLD.tamano
       OR NEW.tipo_contenido IS DISTINCT FROM OLD.tipo_contenido
       OR NEW.creado_en IS DISTINCT FROM OLD.creado_en THEN
        RAISE EXCEPTION 'artefacto inmutable' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.subido_en IS NOT NULL AND NEW.subido_en IS DISTINCT FROM OLD.subido_en THEN
        RAISE EXCEPTION 'subida ya confirmada' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.contenido IS NOT NULL AND (OLD.contenido IS NULL OR NEW.contenido <> OLD.contenido) THEN
        RAISE EXCEPTION 'contenido inmutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.contenido IS NULL AND OLD.contenido IS NOT NULL AND NEW.subido_en IS NULL THEN
        RAISE EXCEPTION 'contenido sin subir' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION artefactos_controlar_cambio() FROM PUBLIC;
CREATE TRIGGER artefactos_controlar_cambio BEFORE UPDATE ON artefactos
    FOR EACH ROW EXECUTE FUNCTION artefactos_controlar_cambio();

-- Privilegios mínimos. fe_api ya tiene SELECT, INSERT en la tabla (incluye
-- las columnas nuevas). fe_worker: solo el estado de la subida y liberar.
GRANT UPDATE (contenido, subido_en, subida_reclamada_hasta, subida_intentos, subida_ultimo_error)
    ON artefactos TO fe_worker;

-- Outbox: cada reclamo del worker marca primero como fallidos los eventos
-- que agotaron sus intentos (`intentos >= max_intentos`). Sin índice ese
-- paso recorría la tabla entera (incluidos los completados, que no se
-- borran): 6 ms por reclamo con 50 000 filas en la prueba de carga, y
-- creciendo con la tabla. Índice parcial casi siempre vacío.
CREATE INDEX outbox_agotados ON outbox (id)
    WHERE completado_en IS NULL AND fallido_en IS NULL AND intentos >= max_intentos;
