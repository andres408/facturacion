-- Consultas que recorrían tablas enteras (Fase 6B; confirmado con EXPLAIN).
--
-- 1. Triggers que comprueban el emisor del objetivo. plpgsql guarda el plan
--    por sesión: preparado con `documentos` vacía, `id = … AND emisor_id = …`
--    quedaba con el índice por emisor y recorría todos sus documentos en
--    cada inserción. `IS NOT DISTINCT FROM` equivale a `=` (`emisor_id` es
--    NOT NULL en todas estas tablas) y deja solo la llave primaria.

CREATE OR REPLACE FUNCTION documentos_contingencia_validar() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM documentos
                    WHERE id = NEW.documento_id AND emisor_id IS NOT DISTINCT FROM NEW.emisor_id) THEN
        RAISE EXCEPTION 'documento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM periodos_contingencia
                    WHERE id = NEW.periodo_id AND emisor_id = NEW.emisor_id AND restablecido_en IS NULL) THEN
        RAISE EXCEPTION 'el periodo de contingencia no está abierto' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION eventos_radian_estado_inicial() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.direccion = 'emitido' AND NEW.estado <> 'firmado' THEN
        RAISE EXCEPTION 'un evento emitido nace firmado' USING ERRCODE = 'check_violation';
    END IF;
    -- El objetivo debe ser del mismo emisor.
    IF NEW.documento_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM documentos
         WHERE id = NEW.documento_id AND emisor_id IS NOT DISTINCT FROM NEW.emisor_id) THEN
        RAISE EXCEPTION 'evento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.recibido_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM documentos_recibidos
         WHERE id = NEW.recibido_id AND emisor_id IS NOT DISTINCT FROM NEW.emisor_id) THEN
        RAISE EXCEPTION 'evento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- 2. Estado de entrega de `GET /v1/documentos/{id}`: último evento de
--    entrega del documento, también completado o fallido. Los otros índices
--    por documento son solo de pendientes, y el outbox no se borra: cada
--    consulta lo recorría entero.
CREATE INDEX outbox_entrega_documento ON outbox (documento_id, id)
    WHERE evento = 'entregar_adquirente';

-- 3. Barrido de la aceptación tácita: busca si la factura ya tuvo ese evento
--    (también fallido) y recorría el outbox entero en cada pasada.
CREATE INDEX outbox_tacita_documento ON outbox (documento_id)
    WHERE evento = 'aceptacion_tacita';
