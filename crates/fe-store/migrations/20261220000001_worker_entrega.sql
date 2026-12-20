-- Fase 5, parte B (worker): nombres de archivo y entregas al adquirente.
--
-- La migración 20261219000001 es inmutable: todo cambio de esquema va aquí.

-- Consecutivo de nombres de archivo (anexo §6.5.7-6.5.8, pág. 303-305):
-- uno por emisor, tipo de archivo (fv, nc, nd, ar, ad, z) y año; ocho dígitos
-- hexadecimales (1 a FFFFFFFF) que se reinician cada 1 de enero. No es un
-- consecutivo fiscal: un hueco no importa, una repetición sí.
CREATE TABLE consecutivos_archivo (
    emisor_id  uuid NOT NULL REFERENCES emisores (id),
    tipo       text NOT NULL CHECK (tipo IN ('fv', 'nc', 'nd', 'ar', 'ad', 'z')),
    anio       smallint NOT NULL CHECK (anio BETWEEN 2000 AND 2999),
    ultimo     bigint NOT NULL CHECK (ultimo BETWEEN 1 AND 4294967295),
    PRIMARY KEY (emisor_id, tipo, anio)
);

-- Nombre asignado a cada archivo de un documento: se asigna una vez y se
-- reutiliza en cada reintento (el mismo ZIP con el mismo nombre).
CREATE TABLE archivos_documento (
    documento_id  uuid NOT NULL REFERENCES documentos (id),
    tipo          text NOT NULL CHECK (tipo IN ('fv', 'nc', 'nd', 'ar', 'ad', 'z')),
    anio          smallint NOT NULL CHECK (anio BETWEEN 2000 AND 2999),
    consecutivo   bigint NOT NULL CHECK (consecutivo BETWEEN 1 AND 4294967295),
    nombre        text NOT NULL UNIQUE CHECK (nombre ~ '^[a-z]{1,2}[0-9]{15}[0-9A-F]{8}\.(xml|zip)$'),
    creado_en     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (documento_id, tipo)
);

-- Entrega al adquirente por correo (anexo §9.1, pág. 635). Idempotencia
-- ante reinicios del worker: `enviando` se confirma ANTES de hablar con el
-- servidor SMTP y `enviado` inmediatamente después de que lo acepta; un
-- reintento no reenvía lo que ya está `enviado`. `message_id` es fijo por
-- documento (el mismo en cada intento). Sin el correo: solo el estado.
CREATE TABLE entregas (
    documento_id    uuid PRIMARY KEY REFERENCES documentos (id),
    estado          text NOT NULL CHECK (estado IN ('enviando', 'enviado', 'sin_correo')),
    message_id      text NOT NULL UNIQUE CHECK (length(message_id) BETWEEN 3 AND 255),
    intentos        integer NOT NULL DEFAULT 0 CHECK (intentos >= 0),
    -- Solo un código (clase de error SMTP); nunca el correo ni el mensaje.
    ultimo_error    text CHECK (length(ultimo_error) <= 200),
    creado_en       timestamptz NOT NULL DEFAULT now(),
    actualizado_en  timestamptz NOT NULL DEFAULT now(),
    enviado_en      timestamptz,
    CHECK ((estado = 'enviado') = (enviado_en IS NOT NULL))
);

-- Una entrega enviada no vuelve atrás.
CREATE FUNCTION entregas_controlar_cambio() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF OLD.estado IN ('enviado', 'sin_correo') AND NEW.estado IS DISTINCT FROM OLD.estado THEN
        RAISE EXCEPTION 'entrega terminada: % -> %', OLD.estado, NEW.estado
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.message_id IS DISTINCT FROM OLD.message_id OR NEW.documento_id IS DISTINCT FROM OLD.documento_id THEN
        RAISE EXCEPTION 'entrega inmutable' USING ERRCODE = 'check_violation';
    END IF;
    NEW.actualizado_en := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER entregas_controlar_cambio BEFORE UPDATE ON entregas
    FOR EACH ROW EXECUTE FUNCTION entregas_controlar_cambio();

REVOKE ALL ON consecutivos_archivo, archivos_documento, entregas FROM PUBLIC;

-- fe_worker: asigna nombres y registra entregas. No borra nada.
GRANT SELECT, INSERT, UPDATE (ultimo) ON consecutivos_archivo TO fe_worker;
GRANT SELECT, INSERT ON archivos_documento TO fe_worker;
GRANT SELECT, INSERT ON entregas TO fe_worker;
GRANT UPDATE (estado, intentos, ultimo_error, actualizado_en, enviado_en) ON entregas TO fe_worker;

-- fe_api: consulta el estado de la entrega (sin datos personales).
GRANT SELECT (documento_id, estado, enviado_en) ON entregas TO fe_api;

-- Reconciliación de envíos inciertos: respuestas "no encontrado" SEGUIDAS
-- de GetStatus para el evento. Solo cuando la DIAN dice que no conoce el
-- documento N veces seguidas se reenvía; un error de red no suma (no dice
-- nada) y una respuesta "en proceso" la reinicia (la DIAN sí lo tiene).
ALTER TABLE outbox
    ADD COLUMN no_encontrado_seguidos integer NOT NULL DEFAULT 0
        CHECK (no_encontrado_seguidos >= 0);
GRANT UPDATE (no_encontrado_seguidos) ON outbox TO fe_worker;
