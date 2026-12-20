-- Esquema inicial de fe-store (Fase 5).
--
-- Lo aplica el rol migrador `fe_migrador` (dueño del esquema `fe`) con
-- `search_path = fe`; los roles y el esquema los crea antes
-- `fe_store::preparar_roles` con un rol administrador. Al final, cada rol
-- de la aplicación recibe solo los privilegios mínimos:
-- - `fe_api`: emite (numera, inserta documento firmado, artefacto XML,
--   outbox, idempotencia, auditoría) y lee. No cambia estados ni toca leases.
-- - `fe_worker`: transiciones de estado, outbox (leases), artefactos de la
--   DIAN/PDF, correo del adquirente y purga de idempotencia. No numera.
--
-- Reglas:
-- - Consecutivos fiscales sin huecos: contador `siguiente` por rango,
--   incrementado con `SELECT ... FOR UPDATE` en la misma transacción que crea
--   el documento. Ninguna SEQUENCE interviene en la numeración.
-- - Sin datos personales en claro: los del adquirente van cifrados
--   (AES-256-GCM) y su identificación solo como HMAC para deduplicar.
-- - La clave técnica, el PIN y el SoftwareID no se guardan: solo la
--   referencia al secreto (Vault KV o archivo de secretos).
-- - Auditoría solo-inserción y encadenada con SHA-256.

-- Emisores (facturadores). `datos` es el tercero del RUT del emisor (JSON de
-- fe_domain::Tercero): razón social, NIT, dirección fiscal.
CREATE TABLE emisores (
    id            uuid PRIMARY KEY,
    nit           text NOT NULL UNIQUE CHECK (nit ~ '^[0-9]{5,15}$'),
    datos         jsonb NOT NULL,
    ambiente      smallint NOT NULL CHECK (ambiente IN (1, 2)),
    -- Referencia del SoftwareID y el PIN (no el valor).
    secretos_ref  text NOT NULL CHECK (secretos_ref ~ '^[a-z0-9][a-z0-9_.-]{0,127}$'),
    activo        boolean NOT NULL DEFAULT true,
    creado_en     timestamptz NOT NULL DEFAULT now()
);

-- Rangos de numeración (resolución DIAN para facturas; prefijo propio para
-- notas). `siguiente` es el próximo consecutivo libre: hasta + 1 = agotado.
CREATE TABLE rangos_numeracion (
    id                 uuid PRIMARY KEY,
    emisor_id          uuid NOT NULL REFERENCES emisores (id),
    clase              text NOT NULL CHECK (clase IN ('factura', 'nota_credito', 'nota_debito')),
    prefijo            text NOT NULL DEFAULT '' CHECK (prefijo ~ '^[A-Z0-9]{0,4}$'),
    resolucion         text CHECK (resolucion ~ '^[0-9]{1,20}$'),
    desde              bigint NOT NULL CHECK (desde >= 1),
    hasta              bigint NOT NULL,
    siguiente          bigint NOT NULL,
    vigencia_desde     date NOT NULL,
    vigencia_hasta     date NOT NULL,
    -- Referencia de la clave técnica del rango (no el valor).
    clave_tecnica_ref  text CHECK (clave_tecnica_ref ~ '^[a-z0-9][a-z0-9_.-]{0,127}$'),
    activo             boolean NOT NULL DEFAULT true,
    creado_en          timestamptz NOT NULL DEFAULT now(),
    CHECK (hasta >= desde),
    CHECK (siguiente BETWEEN desde AND hasta + 1),
    CHECK (vigencia_hasta >= vigencia_desde),
    CHECK (clase <> 'factura' OR (resolucion IS NOT NULL AND clave_tecnica_ref IS NOT NULL)),
    UNIQUE (emisor_id, clase, prefijo, desde)
);

-- Adquirentes con PII mínima y cifrada (Ley 1581): identificación, nombre y
-- correo (para la entrega de la parte B). Teléfono y dirección no se guardan
-- aquí: solo viven en el XML firmado (MinIO).
CREATE TABLE adquirentes (
    id                      uuid PRIMARY KEY,
    emisor_id               uuid NOT NULL REFERENCES emisores (id),
    identificacion_hmac     bytea NOT NULL CHECK (length(identificacion_hmac) = 32),
    identificacion_cifrada  bytea NOT NULL,
    razon_social_cifrada    bytea NOT NULL,
    correo_cifrado          bytea,
    clave_version           smallint NOT NULL CHECK (clave_version >= 1),
    creado_en               timestamptz NOT NULL DEFAULT now(),
    actualizado_en          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (emisor_id, identificacion_hmac)
);

-- Documentos electrónicos. Máquina de estados (trigger más abajo):
-- borrador -> firmado -> enviado -> aceptado | rechazado | incierto.
CREATE TABLE documentos (
    id               uuid PRIMARY KEY,
    emisor_id        uuid NOT NULL REFERENCES emisores (id),
    rango_id         uuid NOT NULL REFERENCES rangos_numeracion (id),
    clase            text NOT NULL CHECK (clase IN ('factura', 'nota_credito', 'nota_debito')),
    -- InvoiceTypeCode (01, 02, 03, 04) o CreditNoteTypeCode 91 / 92 de ND.
    tipo_documento   text NOT NULL CHECK (tipo_documento ~ '^[0-9]{2}$'),
    prefijo          text NOT NULL,
    consecutivo      bigint NOT NULL CHECK (consecutivo >= 1),
    numero           text NOT NULL,
    cufe             text NOT NULL UNIQUE CHECK (cufe ~ '^[0-9a-f]{96}$'),
    estado           text NOT NULL CHECK (estado IN ('borrador', 'firmado', 'enviado', 'aceptado', 'rechazado', 'incierto')),
    emitido_en       timestamptz NOT NULL,
    moneda           text NOT NULL CHECK (moneda ~ '^[A-Z]{3}$'),
    valor_bruto      numeric(20, 2) NOT NULL,
    base_imponible   numeric(20, 2) NOT NULL,
    valor_impuestos  numeric(20, 2) NOT NULL,
    valor_total      numeric(20, 2) NOT NULL,
    adquirente_id    uuid NOT NULL REFERENCES adquirentes (id),
    referencia_id    uuid REFERENCES documentos (id),
    -- Último código de estado de la DIAN (parte B).
    codigo_dian      text CHECK (codigo_dian ~ '^[0-9A-Za-z]{1,8}$'),
    creado_en        timestamptz NOT NULL DEFAULT now(),
    actualizado_en   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (emisor_id, numero),
    UNIQUE (rango_id, consecutivo),
    CHECK (numero = prefijo || consecutivo::text)
);
CREATE INDEX documentos_emisor_estado ON documentos (emisor_id, estado);

-- Transiciones permitidas y columnas inmutables.
CREATE FUNCTION documentos_controlar_cambio() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.emisor_id, NEW.rango_id, NEW.clase, NEW.tipo_documento, NEW.prefijo,
        NEW.consecutivo, NEW.numero, NEW.cufe, NEW.emitido_en, NEW.moneda, NEW.valor_bruto,
        NEW.base_imponible, NEW.valor_impuestos, NEW.valor_total, NEW.adquirente_id,
        NEW.referencia_id, NEW.creado_en)
       IS DISTINCT FROM
       (OLD.id, OLD.emisor_id, OLD.rango_id, OLD.clase, OLD.tipo_documento, OLD.prefijo,
        OLD.consecutivo, OLD.numero, OLD.cufe, OLD.emitido_en, OLD.moneda, OLD.valor_bruto,
        OLD.base_imponible, OLD.valor_impuestos, OLD.valor_total, OLD.adquirente_id,
        OLD.referencia_id, OLD.creado_en) THEN
        RAISE EXCEPTION 'documento inmutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.estado IS DISTINCT FROM OLD.estado AND NOT (
           (OLD.estado = 'borrador' AND NEW.estado = 'firmado')
        OR (OLD.estado = 'firmado'  AND NEW.estado = 'enviado')
        OR (OLD.estado = 'enviado'  AND NEW.estado IN ('aceptado', 'rechazado', 'incierto'))
        OR (OLD.estado = 'incierto' AND NEW.estado IN ('enviado', 'aceptado', 'rechazado'))
    ) THEN
        RAISE EXCEPTION 'transición de estado no permitida: % -> %', OLD.estado, NEW.estado
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.actualizado_en := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_controlar_cambio BEFORE UPDATE ON documentos
    FOR EACH ROW EXECUTE FUNCTION documentos_controlar_cambio();

CREATE FUNCTION documentos_estado_inicial() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.estado NOT IN ('borrador', 'firmado') THEN
        RAISE EXCEPTION 'estado inicial no permitido: %', NEW.estado USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_estado_inicial BEFORE INSERT ON documentos
    FOR EACH ROW EXECUTE FUNCTION documentos_estado_inicial();

-- `siguiente` solo avanza de a uno (asignación de un consecutivo): ningún
-- rol puede saltar ni retroceder la numeración.
CREATE FUNCTION rangos_controlar_siguiente() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.siguiente IS DISTINCT FROM OLD.siguiente AND NEW.siguiente <> OLD.siguiente + 1 THEN
        RAISE EXCEPTION 'siguiente solo puede avanzar de a uno' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.id, NEW.emisor_id, NEW.clase, NEW.prefijo, NEW.resolucion, NEW.desde, NEW.hasta,
        NEW.vigencia_desde, NEW.vigencia_hasta)
       IS DISTINCT FROM
       (OLD.id, OLD.emisor_id, OLD.clase, OLD.prefijo, OLD.resolucion, OLD.desde, OLD.hasta,
        OLD.vigencia_desde, OLD.vigencia_hasta) THEN
        RAISE EXCEPTION 'los datos de la resolución son inmutables' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER rangos_controlar_siguiente BEFORE UPDATE ON rangos_numeracion
    FOR EACH ROW EXECUTE FUNCTION rangos_controlar_siguiente();

-- El documento debe corresponder a un consecutivo ya asignado de su rango:
-- mismo emisor, clase y prefijo; consecutivo en [desde, hasta] y menor que
-- `siguiente`; fecha de emisión (Colombia, UTC-5) dentro de la vigencia.
CREATE FUNCTION documentos_validar_rango() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
DECLARE
    r rangos_numeracion%ROWTYPE;
    fecha date;
BEGIN
    SELECT * INTO r FROM rangos_numeracion WHERE id = NEW.rango_id;
    IF NOT FOUND OR r.emisor_id <> NEW.emisor_id OR r.clase <> NEW.clase OR r.prefijo <> NEW.prefijo THEN
        RAISE EXCEPTION 'el documento no corresponde al rango' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.consecutivo < r.desde OR NEW.consecutivo > r.hasta OR NEW.consecutivo >= r.siguiente THEN
        RAISE EXCEPTION 'consecutivo fuera del rango asignado' USING ERRCODE = 'check_violation';
    END IF;
    fecha := ((NEW.emitido_en AT TIME ZONE 'UTC') - interval '5 hours')::date;
    IF fecha < r.vigencia_desde OR fecha > r.vigencia_hasta THEN
        RAISE EXCEPTION 'fecha de emisión fuera de la vigencia del rango' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_validar_rango BEFORE INSERT ON documentos
    FOR EACH ROW EXECUTE FUNCTION documentos_validar_rango();

-- Artefactos en el almacén WORM (MinIO): llave del objeto y SHA-256.
CREATE TABLE artefactos (
    id              uuid PRIMARY KEY,
    documento_id    uuid NOT NULL REFERENCES documentos (id),
    tipo            text NOT NULL CHECK (tipo IN ('xml_firmado', 'application_response', 'attached_document', 'pdf', 'zip_envio')),
    llave_objeto    text NOT NULL UNIQUE CHECK (length(llave_objeto) <= 512 AND llave_objeto ~ '^[A-Za-z0-9/._-]+$'),
    sha256          bytea NOT NULL CHECK (length(sha256) = 32),
    tamano          bigint NOT NULL CHECK (tamano >= 0),
    tipo_contenido  text NOT NULL,
    creado_en       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (documento_id, tipo)
);

-- Outbox transaccional para el worker. `id` es un identificador técnico (una
-- identidad, no un consecutivo fiscal: sus huecos no importan).
CREATE TABLE outbox (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    documento_id     uuid NOT NULL REFERENCES documentos (id),
    evento           text NOT NULL CHECK (evento IN ('enviar_dian', 'consultar_estado', 'entregar_adquirente')),
    creado_en        timestamptz NOT NULL DEFAULT now(),
    disponible_en    timestamptz NOT NULL DEFAULT now(),
    intentos         integer NOT NULL DEFAULT 0 CHECK (intentos >= 0),
    max_intentos     integer NOT NULL DEFAULT 20 CHECK (max_intentos >= 1),
    bloqueado_hasta  timestamptz,
    bloqueado_por    text CHECK (length(bloqueado_por) <= 128),
    completado_en    timestamptz,
    fallido_en       timestamptz,
    -- Solo un código (regla DIAN, clase de error); nunca XML ni PII.
    ultimo_error     text CHECK (length(ultimo_error) <= 200)
);
CREATE INDEX outbox_pendientes ON outbox (disponible_en, id)
    WHERE completado_en IS NULL AND fallido_en IS NULL;
CREATE UNIQUE INDEX outbox_un_pendiente_por_evento ON outbox (documento_id, evento)
    WHERE completado_en IS NULL AND fallido_en IS NULL;

-- Idempotencia de la API: (emisor, llave) -> hash de la petición y la
-- respuesta guardada. Se inserta en la misma transacción que el documento.
CREATE TABLE idempotencia (
    emisor_id      uuid NOT NULL REFERENCES emisores (id),
    llave          text NOT NULL CHECK (length(llave) BETWEEN 1 AND 255),
    hash_peticion  bytea NOT NULL CHECK (length(hash_peticion) = 32),
    estado_http    smallint,
    respuesta      bytea,
    documento_id   uuid REFERENCES documentos (id),
    creado_en      timestamptz NOT NULL,
    expira_en      timestamptz NOT NULL,
    PRIMARY KEY (emisor_id, llave),
    CHECK (expira_en > creado_en)
);
CREATE INDEX idempotencia_expira ON idempotencia (expira_en);

-- Registro de accesos a documentos (Ley 1581: quién descargó qué). Fuera
-- de la cadena de auditoría para no serializar las lecturas en su cabeza.
-- `id` es técnico.
CREATE TABLE accesos (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    emisor_id     uuid NOT NULL REFERENCES emisores (id),
    documento_id  uuid NOT NULL REFERENCES documentos (id),
    cliente       text NOT NULL CHECK (cliente ~ '^[A-Za-z0-9_.-]{1,64}$'),
    recurso       text NOT NULL CHECK (recurso IN ('xml', 'pdf', 'application_response', 'attached_document')),
    ocurrido_en   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX accesos_documento ON accesos (documento_id, ocurrido_en);

-- Auditoría encadenada: una cadena por emisor.
--   hash = SHA-256(hash_anterior || evento)
-- `evento` es el JSON canónico (exactamente los bytes UTF-8 que se hashean),
-- sin datos personales. La cabeza de cada cadena vive en
-- `auditoria_cadenas`; el trigger SECURITY DEFINER la avanza, así que el rol
-- de la aplicación no puede escribirla directamente.
CREATE TABLE auditoria_cadenas (
    emisor_id         uuid PRIMARY KEY REFERENCES emisores (id),
    ultima_secuencia  bigint NOT NULL CHECK (ultima_secuencia >= 0),
    ultimo_hash       bytea NOT NULL CHECK (length(ultimo_hash) = 32)
);

CREATE TABLE auditoria (
    emisor_id      uuid NOT NULL REFERENCES emisores (id),
    secuencia      bigint NOT NULL CHECK (secuencia >= 1),
    ocurrido_en    timestamptz NOT NULL,
    tipo           text NOT NULL CHECK (tipo ~ '^[a-z][a-z_.]{0,63}$'),
    entidad_id     uuid,
    evento         text NOT NULL CHECK (length(evento) <= 8192),
    hash_anterior  bytea NOT NULL CHECK (length(hash_anterior) = 32),
    hash           bytea NOT NULL CHECK (length(hash) = 32),
    PRIMARY KEY (emisor_id, secuencia)
);

CREATE FUNCTION auditoria_crear_cadena() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = fe, pg_temp AS $$
BEGIN
    INSERT INTO auditoria_cadenas (emisor_id, ultima_secuencia, ultimo_hash)
    VALUES (NEW.id, 0, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
    RETURN NEW;
END
$$;
CREATE TRIGGER emisores_crear_cadena AFTER INSERT ON emisores
    FOR EACH ROW EXECUTE FUNCTION auditoria_crear_cadena();

-- Encadena cada inserción: toma la cabeza con FOR UPDATE (serializa por
-- emisor hasta el COMMIT), fija secuencia, hash_anterior y hash, y avanza la
-- cabeza. Ignora lo que el cliente mande en esas columnas.
CREATE FUNCTION auditoria_encadenar() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = fe, pg_temp AS $$
DECLARE
    cabeza auditoria_cadenas%ROWTYPE;
BEGIN
    SELECT * INTO cabeza FROM auditoria_cadenas WHERE emisor_id = NEW.emisor_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'cadena de auditoría inexistente' USING ERRCODE = 'foreign_key_violation';
    END IF;
    NEW.secuencia := cabeza.ultima_secuencia + 1;
    NEW.hash_anterior := cabeza.ultimo_hash;
    NEW.hash := sha256(cabeza.ultimo_hash || convert_to(NEW.evento, 'UTF8'));
    UPDATE auditoria_cadenas
       SET ultima_secuencia = NEW.secuencia, ultimo_hash = NEW.hash
     WHERE emisor_id = NEW.emisor_id;
    RETURN NEW;
END
$$;
CREATE TRIGGER auditoria_encadenar BEFORE INSERT ON auditoria
    FOR EACH ROW EXECUTE FUNCTION auditoria_encadenar();

-- Solo-inserción, también para el dueño (además del REVOKE al rol app).
CREATE FUNCTION auditoria_inmutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'la auditoría es solo-inserción' USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER auditoria_sin_update_delete BEFORE UPDATE OR DELETE ON auditoria
    FOR EACH ROW EXECUTE FUNCTION auditoria_inmutable();
CREATE TRIGGER auditoria_sin_truncate BEFORE TRUNCATE ON auditoria
    FOR EACH STATEMENT EXECUTE FUNCTION auditoria_inmutable();

-- Las funciones SECURITY DEFINER no se pueden invocar directamente.
REVOKE ALL ON FUNCTION auditoria_crear_cadena() FROM PUBLIC;
REVOKE ALL ON FUNCTION auditoria_encadenar() FROM PUBLIC;

-- Privilegios mínimos. Nada por defecto.
REVOKE ALL ON ALL TABLES IN SCHEMA fe FROM PUBLIC;

-- fe_api: emitir y leer.
GRANT SELECT ON emisores, rangos_numeracion TO fe_api;
GRANT UPDATE (siguiente) ON rangos_numeracion TO fe_api;
-- Adquirentes: inserta o re-cifra; no puede leer los valores cifrados.
GRANT SELECT (id, emisor_id, identificacion_hmac, clave_version) ON adquirentes TO fe_api;
GRANT INSERT ON adquirentes TO fe_api;
GRANT UPDATE (identificacion_cifrada, razon_social_cifrada, correo_cifrado, clave_version, actualizado_en) ON adquirentes TO fe_api;
GRANT SELECT, INSERT ON documentos TO fe_api;
GRANT SELECT, INSERT ON artefactos TO fe_api;
GRANT SELECT, INSERT ON outbox TO fe_api;
GRANT SELECT, INSERT, UPDATE ON idempotencia TO fe_api;
GRANT SELECT ON auditoria_cadenas TO fe_api;
GRANT SELECT, INSERT ON auditoria TO fe_api;
GRANT INSERT ON accesos TO fe_api;
GRANT SELECT (id) ON accesos TO fe_api;

-- fe_worker: estados, outbox, artefactos, entrega y purga. No numera.
GRANT SELECT ON emisores, rangos_numeracion TO fe_worker;
GRANT SELECT ON adquirentes TO fe_worker;
GRANT SELECT ON documentos TO fe_worker;
GRANT UPDATE (estado, codigo_dian) ON documentos TO fe_worker;
GRANT SELECT, INSERT ON artefactos TO fe_worker;
GRANT SELECT, INSERT ON outbox TO fe_worker;
GRANT UPDATE (disponible_en, intentos, bloqueado_hasta, bloqueado_por, completado_en, fallido_en, ultimo_error) ON outbox TO fe_worker;
GRANT SELECT (emisor_id, llave, expira_en), DELETE ON idempotencia TO fe_worker;
GRANT SELECT ON auditoria_cadenas TO fe_worker;
GRANT SELECT, INSERT ON auditoria TO fe_worker;

-- `/ready` compara la versión aplicada con la que espera el binario.
GRANT SELECT ON _sqlx_migrations TO fe_api, fe_worker;
