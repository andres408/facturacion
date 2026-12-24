-- Fase 6, parte B: contingencia tipo 03 (inconvenientes tecnológicos del
-- FACTURADOR, no de la DIAN).
--
-- Las migraciones 20261219000001, 20261220000001 y 20261221000001 son
-- inmutables: todo cambio de esquema va aquí o en posteriores.
--
-- Fuentes:
-- - Res. DIAN 000227 de 2025, art. 1.5.1.5.7.1 num. 1.1 (1.1.1 factura de
--   talonario o de papel mientras dure el inconveniente, que puede generarse
--   "a través de sistemas informáticos electrónicos"; 1.1.2 transcripción
--   mediante "factura tipo 3" con CUDE y transmisión dentro de las 48 horas
--   siguientes al momento en que se supera el inconveniente).
-- - Anexo técnico 1.9, §12.1 pág. 679 (SendBillSync; notas crédito/débito y
--   ApplicationResponse no tienen esquema de contingencia: numeración
--   normal y se transmiten al superar el inconveniente), §11.4.1 pág.
--   661-663 (CUDE con el PIN: "a este rango autorizado no se le asigna una
--   clave técnica"; Nota-1: el rango se verifica contra la numeración de
--   contingencia), FAI01-FAI06 pág. 33-34 y 388-389 (AdditionalDocumentReference
--   obligatorio en el tipo 03).
--
-- Tablas:
-- - `rangos_numeracion.contingencia`: rango propio de contingencia (solo
--   facturas, con resolución y sin clave técnica). Un documento tipo 03 solo
--   puede tomar número de un rango de contingencia y viceversa.
-- - `periodos_contingencia`: modo contingencia por emisor (a lo sumo uno
--   abierto). Origen manual (endpoint auditado), por configuración o
--   automático (circuit breaker, apagado por defecto). Al restablecer corre
--   el plazo legal (`plazo_horas`, 48).
-- - `documentos_contingencia`: documentos emitidos durante un periodo (las
--   facturas 03 y las notas generadas en él). Su `enviar_dian` queda
--   retenido (`disponible_en = 'infinity'`) hasta que el periodo se
--   restablece; el worker lo libera en orden.
-- - `entregas_contingencia`: correo de la representación gráfica de la
--   factura de talonario (PDF, sin validar) al adquirente durante la
--   contingencia; la entrega electrónica normal (`entregas`) ocurre después
--   de la validación.

-- 1. Rangos de contingencia --------------------------------------------------

ALTER TABLE rangos_numeracion ADD COLUMN contingencia boolean NOT NULL DEFAULT false;

-- La restricción original "factura => resolución y clave técnica" no tiene
-- nombre propio: se busca por su definición.
DO $$
DECLARE
    c text;
BEGIN
    SELECT conname INTO c FROM pg_constraint
     WHERE conrelid = 'rangos_numeracion'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%resolucion IS NOT NULL%clave_tecnica_ref IS NOT NULL%';
    IF c IS NULL THEN
        RAISE EXCEPTION 'restricción de resolución y clave técnica no encontrada';
    END IF;
    EXECUTE format('ALTER TABLE rangos_numeracion DROP CONSTRAINT %I', c);
END
$$;
ALTER TABLE rangos_numeracion
    ADD CONSTRAINT rangos_factura_con_resolucion CHECK (clase <> 'factura' OR resolucion IS NOT NULL),
    ADD CONSTRAINT rangos_clave_tecnica CHECK (
        (contingencia AND clase = 'factura' AND clave_tecnica_ref IS NULL)
        OR (NOT contingencia AND (clase <> 'factura' OR clave_tecnica_ref IS NOT NULL)));

-- `contingencia` también es inmutable.
CREATE OR REPLACE FUNCTION rangos_controlar_siguiente() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.siguiente IS DISTINCT FROM OLD.siguiente AND NEW.siguiente <> OLD.siguiente + 1 THEN
        RAISE EXCEPTION 'siguiente solo puede avanzar de a uno' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.id, NEW.emisor_id, NEW.clase, NEW.prefijo, NEW.resolucion, NEW.desde, NEW.hasta,
        NEW.vigencia_desde, NEW.vigencia_hasta, NEW.contingencia)
       IS DISTINCT FROM
       (OLD.id, OLD.emisor_id, OLD.clase, OLD.prefijo, OLD.resolucion, OLD.desde, OLD.hasta,
        OLD.vigencia_desde, OLD.vigencia_hasta, OLD.contingencia) THEN
        RAISE EXCEPTION 'los datos de la resolución son inmutables' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- Sin mezclar rangos: factura 03 <=> rango de contingencia.
CREATE FUNCTION documentos_validar_contingencia() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
DECLARE
    de_contingencia boolean;
BEGIN
    SELECT contingencia INTO de_contingencia FROM rangos_numeracion WHERE id = NEW.rango_id;
    IF (NEW.clase = 'factura' AND NEW.tipo_documento = '03') IS DISTINCT FROM coalesce(de_contingencia, false) THEN
        RAISE EXCEPTION 'la factura tipo 03 solo usa la numeración de contingencia (y esa numeración solo el tipo 03)'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_validar_contingencia BEFORE INSERT ON documentos
    FOR EACH ROW EXECUTE FUNCTION documentos_validar_contingencia();

-- 2. Periodos de contingencia -------------------------------------------------

CREATE TABLE periodos_contingencia (
    id                uuid PRIMARY KEY,
    emisor_id         uuid NOT NULL REFERENCES emisores (id),
    -- manual: endpoint administrativo; configuracion: FE_CONTINGENCIA_NITS
    -- en fe-api; automatico: circuit breaker de la DIAN abierto más de N
    -- minutos (fe-worker, apagado por defecto).
    origen            text NOT NULL CHECK (origen IN ('manual', 'configuracion', 'automatico')),
    -- Código corto del motivo (sin texto libre: no debe traer datos personales).
    motivo            text NOT NULL CHECK (motivo ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    iniciado_por      text NOT NULL CHECK (iniciado_por ~ '^[A-Za-z0-9_.-]{1,64}$'),
    iniciado_en       timestamptz NOT NULL DEFAULT now(),
    restablecido_por  text CHECK (restablecido_por ~ '^[A-Za-z0-9_.-]{1,64}$'),
    restablecido_en   timestamptz,
    -- Plazo legal para transmitir desde que se supera el inconveniente
    -- (Res. 000227 art. 1.5.1.5.7.1 num. 1.1.2: 48 horas).
    plazo_horas       smallint NOT NULL DEFAULT 48 CHECK (plazo_horas BETWEEN 1 AND 48),
    CHECK ((restablecido_en IS NULL) = (restablecido_por IS NULL)),
    CHECK (restablecido_en IS NULL OR restablecido_en >= iniciado_en)
);
-- A lo sumo un periodo abierto por emisor.
CREATE UNIQUE INDEX periodos_contingencia_abierto ON periodos_contingencia (emisor_id)
    WHERE restablecido_en IS NULL;
CREATE INDEX periodos_contingencia_emisor ON periodos_contingencia (emisor_id, iniciado_en DESC);

-- Un periodo solo se cierra (una vez); nada más cambia.
CREATE FUNCTION periodos_contingencia_controlar_cambio() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.emisor_id, NEW.origen, NEW.motivo, NEW.iniciado_por, NEW.iniciado_en, NEW.plazo_horas)
       IS DISTINCT FROM
       (OLD.id, OLD.emisor_id, OLD.origen, OLD.motivo, OLD.iniciado_por, OLD.iniciado_en, OLD.plazo_horas)
       OR OLD.restablecido_en IS NOT NULL THEN
        RAISE EXCEPTION 'periodo de contingencia inmutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER periodos_contingencia_controlar_cambio BEFORE UPDATE ON periodos_contingencia
    FOR EACH ROW EXECUTE FUNCTION periodos_contingencia_controlar_cambio();

-- 3. Documentos emitidos en contingencia -------------------------------------

CREATE TABLE documentos_contingencia (
    documento_id  uuid PRIMARY KEY REFERENCES documentos (id),
    periodo_id    uuid NOT NULL REFERENCES periodos_contingencia (id),
    emisor_id     uuid NOT NULL REFERENCES emisores (id),
    creado_en     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX documentos_contingencia_periodo ON documentos_contingencia (periodo_id);

-- Mismo emisor y periodo abierto: después de restablecer no se puede
-- emitir nada "en contingencia".
CREATE FUNCTION documentos_contingencia_validar() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM documentos WHERE id = NEW.documento_id AND emisor_id = NEW.emisor_id) THEN
        RAISE EXCEPTION 'documento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM periodos_contingencia
                    WHERE id = NEW.periodo_id AND emisor_id = NEW.emisor_id AND restablecido_en IS NULL) THEN
        RAISE EXCEPTION 'el periodo de contingencia no está abierto' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_contingencia_validar BEFORE INSERT ON documentos_contingencia
    FOR EACH ROW EXECUTE FUNCTION documentos_contingencia_validar();

-- Toda factura 03 pertenece a un periodo (se comprueba al COMMIT: el
-- documento se inserta antes que su fila de contingencia).
CREATE FUNCTION documentos_exigir_periodo() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.clase = 'factura' AND NEW.tipo_documento = '03'
       AND NOT EXISTS (SELECT 1 FROM documentos_contingencia WHERE documento_id = NEW.id) THEN
        RAISE EXCEPTION 'factura tipo 03 sin periodo de contingencia' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER documentos_exigir_periodo AFTER INSERT ON documentos
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION documentos_exigir_periodo();

-- 4. Outbox y artefactos -----------------------------------------------------

ALTER TABLE outbox DROP CONSTRAINT outbox_evento_check;
ALTER TABLE outbox DROP CONSTRAINT outbox_objetivo_del_evento;
ALTER TABLE outbox
    ADD CONSTRAINT outbox_evento_check CHECK (evento IN (
        'enviar_dian', 'consultar_estado', 'entregar_adquirente',
        'aceptacion_tacita', 'enviar_evento', 'validar_recibido', 'entregar_contingencia')),
    ADD CONSTRAINT outbox_objetivo_del_evento CHECK (
        (evento IN ('enviar_dian', 'consultar_estado', 'entregar_adquirente', 'aceptacion_tacita',
                    'entregar_contingencia')
            AND documento_id IS NOT NULL)
        OR (evento = 'enviar_evento' AND evento_radian_id IS NOT NULL)
        OR (evento = 'validar_recibido' AND recibido_id IS NOT NULL));
-- Eventos retenidos (`disponible_en = 'infinity'`) por documento: los
-- libera el worker al restablecer.
CREATE INDEX outbox_retenidos ON outbox (documento_id)
    WHERE disponible_en = 'infinity' AND completado_en IS NULL AND fallido_en IS NULL;

-- PDF de la factura de talonario (sin validación de la DIAN): artefacto
-- propio, distinto de la representación gráfica posterior a la validación.
ALTER TABLE artefactos DROP CONSTRAINT artefactos_tipo_check;
ALTER TABLE artefactos ADD CONSTRAINT artefactos_tipo_check CHECK (tipo IN (
    'xml_firmado', 'application_response', 'attached_document', 'pdf', 'zip_envio',
    'pdf_contingencia'));

-- 5. Entrega de la factura de talonario ---------------------------------------

CREATE TABLE entregas_contingencia (
    documento_id    uuid PRIMARY KEY REFERENCES documentos (id),
    estado          text NOT NULL CHECK (estado IN ('enviando', 'enviado', 'sin_correo')),
    message_id      text NOT NULL UNIQUE CHECK (length(message_id) BETWEEN 3 AND 255),
    intentos        integer NOT NULL DEFAULT 0 CHECK (intentos >= 0),
    ultimo_error    text CHECK (length(ultimo_error) <= 200),
    creado_en       timestamptz NOT NULL DEFAULT now(),
    actualizado_en  timestamptz NOT NULL DEFAULT now(),
    enviado_en      timestamptz,
    CHECK ((estado = 'enviado') = (enviado_en IS NOT NULL))
);
-- Misma regla que `entregas`: una entrega terminada no vuelve atrás.
CREATE TRIGGER entregas_contingencia_controlar_cambio BEFORE UPDATE ON entregas_contingencia
    FOR EACH ROW EXECUTE FUNCTION entregas_controlar_cambio();

-- 6. Privilegios mínimos -----------------------------------------------------

REVOKE ALL ON periodos_contingencia, documentos_contingencia, entregas_contingencia FROM PUBLIC;

-- fe_api: activa (endpoint o configuración) y restablece; emite en
-- contingencia. `UPDATE` de las columnas del cierre también habilita el
-- `SELECT ... FOR SHARE` con que la emisión bloquea el periodo.
GRANT SELECT, INSERT ON periodos_contingencia TO fe_api;
GRANT UPDATE (restablecido_por, restablecido_en) ON periodos_contingencia TO fe_api;
GRANT SELECT, INSERT ON documentos_contingencia TO fe_api;
GRANT SELECT (documento_id, estado, enviado_en) ON entregas_contingencia TO fe_api;

-- fe_worker: activación automática (solo inserta), libera y transmite,
-- entrega el PDF de la factura de talonario. No restablece.
GRANT SELECT, INSERT ON periodos_contingencia TO fe_worker;
GRANT SELECT ON documentos_contingencia TO fe_worker;
GRANT SELECT, INSERT ON entregas_contingencia TO fe_worker;
GRANT UPDATE (estado, intentos, ultimo_error, actualizado_en, enviado_en) ON entregas_contingencia TO fe_worker;
