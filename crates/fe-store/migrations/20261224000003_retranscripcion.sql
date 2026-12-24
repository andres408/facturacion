-- Nueva transcripción de una factura tipo 03 rechazada por la DIAN.
--
-- La factura de talonario ya se entregó y no cambia; lo que se corrige es su
-- transcripción. `cbc:IssueDate` debe ser la fecha de la firma (FAD09e, pág.
-- 384), así que la corregida lleva otra fecha y otro CUDE: es un documento
-- nuevo, con el siguiente número del rango de contingencia, cuyo
-- `AdditionalDocumentReference` apunta a la factura de talonario original
-- (FAI02-FAI05, pág. 34 y 388-389). El rechazado queda como estaba.
--
-- - `reemplaza_id`: la transcripción rechazada que esta sustituye (a lo
--   sumo una por rechazada: la cadena es lineal).
-- - `talonario_id`: el documento con el que se expidió la factura de
--   talonario (el primero de la cadena).
-- El periodo es el mismo, también restablecido: el plazo legal no se
-- reinicia.
ALTER TABLE documentos_contingencia
    ADD COLUMN reemplaza_id uuid UNIQUE REFERENCES documentos_contingencia (documento_id),
    ADD COLUMN talonario_id uuid REFERENCES documentos_contingencia (documento_id),
    ADD CONSTRAINT documentos_contingencia_reemplazo CHECK (
        (reemplaza_id IS NULL) = (talonario_id IS NULL)
        AND reemplaza_id <> documento_id AND talonario_id <> documento_id);

CREATE OR REPLACE FUNCTION documentos_contingencia_validar() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM documentos
                    WHERE id = NEW.documento_id AND emisor_id IS NOT DISTINCT FROM NEW.emisor_id) THEN
        RAISE EXCEPTION 'documento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.reemplaza_id IS NOT NULL THEN
        IF NOT EXISTS (SELECT 1 FROM documentos WHERE id = NEW.documento_id AND tipo_documento = '03')
           OR NOT EXISTS (
            SELECT 1 FROM documentos_contingencia r JOIN documentos d ON d.id = r.documento_id
             WHERE r.documento_id = NEW.reemplaza_id
               AND r.emisor_id IS NOT DISTINCT FROM NEW.emisor_id
               AND r.periodo_id IS NOT DISTINCT FROM NEW.periodo_id
               AND coalesce(r.talonario_id, r.documento_id) = NEW.talonario_id
               AND d.tipo_documento = '03' AND d.estado = 'rechazado') THEN
            RAISE EXCEPTION 'solo se vuelve a transcribir una factura tipo 03 rechazada'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM periodos_contingencia
                    WHERE id = NEW.periodo_id AND emisor_id = NEW.emisor_id AND restablecido_en IS NULL) THEN
        RAISE EXCEPTION 'el periodo de contingencia no está abierto' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
