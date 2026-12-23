-- Fase 6, parte A: eventos RADIAN (anexo 1.9, §6.5, pág. 271-302) y buzón
-- de recepción de facturas de proveedores.
--
-- Las migraciones 20261219000001 y 20261220000001 son inmutables: todo
-- cambio de esquema va aquí o en posteriores.
--
-- - `documentos_recibidos`: facturas de proveedores recibidas en el buzón
--   (nosotros somos el adquirente). La razón social del proveedor va
--   cifrada (puede ser una persona natural).
-- - `eventos_radian`: eventos 030-034, emitidos por nosotros (como
--   adquirente sobre un documento recibido, o la 034 tácita como emisor
--   sobre una factura propia) o recibidos del adquirente de una factura
--   propia. Uno vigente por tipo y factura (LGC01).
-- - `consecutivos_evento`: `cbc:ID` propio de los eventos (AAD05).
-- - `outbox`: además de documentos, apunta a un evento RADIAN o a un
--   documento recibido (exactamente uno). `emisor_id` explícito (lo llena
--   un trigger desde el objetivo): las consultas del worker ya no dependen
--   de `documentos`.

CREATE TABLE documentos_recibidos (
    id                     uuid PRIMARY KEY,
    -- El emisor del sistema que es el adquirente de la factura.
    emisor_id              uuid NOT NULL REFERENCES emisores (id),
    cufe                   text NOT NULL CHECK (cufe ~ '^[0-9a-f]{96}$'),
    -- `cbc:ID`: 1-50 caracteres (mismo límite que AAD05 de los eventos).
    numero                 text NOT NULL CHECK (numero ~ '^[A-Za-z0-9_-]{1,50}$'),
    tipo_documento         text NOT NULL CHECK (tipo_documento ~ '^[0-9]{2}$'),
    ambiente               smallint NOT NULL CHECK (ambiente IN (1, 2)),
    -- Documento del proveedor sin DV ni guion (NIT: solo dígitos; la app
    -- lo valida antes y responde 422).
    nit_proveedor          text NOT NULL CHECK (nit_proveedor ~ '^[A-Za-z0-9]{1,20}$'),
    -- `CompanyID/@schemeName` (tipo de documento, `31` NIT) y
    -- `AdditionalAccountID` (1 jurídica, 2 natural) del proveedor: con
    -- ellos se arma el `ReceiverParty` de los eventos (AAG08, AAG23).
    tipo_doc_proveedor     text NOT NULL CHECK (tipo_doc_proveedor ~ '^[0-9]{2}$'),
    tipo_org_proveedor     smallint NOT NULL CHECK (tipo_org_proveedor IN (1, 2)),
    CHECK (tipo_doc_proveedor <> '31' OR nit_proveedor ~ '^[0-9]{3,15}$'),
    razon_social_cifrada   bytea NOT NULL,
    clave_version          smallint NOT NULL,
    emitida_en             timestamptz NOT NULL,
    -- `PaymentMeans/ID`: 1 contado, 2 crédito.
    forma_pago             text CHECK (forma_pago IN ('1', '2')),
    moneda                 text NOT NULL CHECK (moneda ~ '^[A-Z]{3}$'),
    valor_total            numeric(20, 2) NOT NULL CHECK (valor_total >= 0),
    -- recibido: firma y consistencia verificadas; validado: la DIAN lo
    -- confirmó con GetStatus; invalido: la DIAN no lo reconoce como válido.
    estado                 text NOT NULL DEFAULT 'recibido'
                           CHECK (estado IN ('recibido', 'validado', 'invalido')),
    codigo_dian            text CHECK (codigo_dian ~ '^[0-9A-Za-z_-]{1,40}$'),
    llave_attached         text NOT NULL UNIQUE CHECK (length(llave_attached) <= 512 AND llave_attached ~ '^[A-Za-z0-9/._-]+$'),
    sha256_attached        bytea NOT NULL CHECK (length(sha256_attached) = 32),
    llave_xml              text NOT NULL UNIQUE CHECK (length(llave_xml) <= 512 AND llave_xml ~ '^[A-Za-z0-9/._-]+$'),
    sha256_xml             bytea NOT NULL CHECK (length(sha256_xml) = 32),
    recibido_en            timestamptz NOT NULL DEFAULT now(),
    actualizado_en         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (emisor_id, cufe)
);

CREATE FUNCTION documentos_recibidos_controlar_cambio() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF OLD.estado <> 'recibido' AND NEW.estado IS DISTINCT FROM OLD.estado THEN
        RAISE EXCEPTION 'documento recibido ya resuelto: % -> %', OLD.estado, NEW.estado
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.actualizado_en := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER documentos_recibidos_controlar_cambio BEFORE UPDATE ON documentos_recibidos
    FOR EACH ROW EXECUTE FUNCTION documentos_recibidos_controlar_cambio();

CREATE TABLE eventos_radian (
    id              uuid PRIMARY KEY,
    emisor_id       uuid NOT NULL REFERENCES emisores (id),
    -- emitido: lo generamos y firmamos; recibido: lo generó el adquirente
    -- de una factura nuestra.
    direccion       text NOT NULL CHECK (direccion IN ('emitido', 'recibido')),
    documento_id    uuid REFERENCES documentos (id),
    recibido_id     uuid REFERENCES documentos_recibidos (id),
    tipo            text NOT NULL CHECK (tipo IN ('030', '031', '032', '033', '034')),
    -- AAD05: `cbc:ID` del evento, 1-50 caracteres.
    numero          text NOT NULL CHECK (numero ~ '^[A-Za-z0-9_-]{1,50}$'),
    cude            text NOT NULL UNIQUE CHECK (cude ~ '^[0-9a-f]{96}$'),
    emitido_en      timestamptz NOT NULL,
    concepto        text CHECK (concepto IN ('01', '02', '03', '04')),
    estado          text NOT NULL CHECK (estado IN ('firmado', 'enviado', 'incierto', 'aceptado', 'rechazado', 'registrado')),
    codigo_dian     text CHECK (codigo_dian ~ '^[0-9A-Za-z_-]{1,40}$'),
    llave_xml       text NOT NULL UNIQUE CHECK (length(llave_xml) <= 512 AND llave_xml ~ '^[A-Za-z0-9/._-]+$'),
    sha256_xml      bytea NOT NULL CHECK (length(sha256_xml) = 32),
    llave_ar        text UNIQUE CHECK (length(llave_ar) <= 512 AND llave_ar ~ '^[A-Za-z0-9/._-]+$'),
    sha256_ar       bytea CHECK (length(sha256_ar) = 32),
    -- Nombre del XML del evento (§6.5.7, pág. 303-304): `ar` + NIT + PPP +
    -- año + consecutivo hexadecimal de `consecutivos_archivo` (tipo `ar`,
    -- por emisor y año). Se asigna una vez, antes del primer envío, y se
    -- reutiliza en cada reintento.
    archivo_anio        smallint CHECK (archivo_anio BETWEEN 2000 AND 2999),
    archivo_consecutivo bigint CHECK (archivo_consecutivo BETWEEN 1 AND 4294967295),
    archivo_nombre      text UNIQUE CHECK (archivo_nombre ~ '^ar[0-9]{15}[0-9A-F]{8}\.xml$'),
    -- Registro local (transmisión o recepción): con `emitido_en` define el
    -- inicio del plazo de la aceptación tácita (LGC14).
    creado_en       timestamptz NOT NULL DEFAULT now(),
    actualizado_en  timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(documento_id, recibido_id) = 1),
    CHECK ((tipo = '031') = (concepto IS NOT NULL)),
    CHECK ((direccion = 'recibido') = (estado = 'registrado')),
    -- Los eventos sobre facturas recibidas los emitimos nosotros (030-033);
    -- sobre las propias, recibimos 030-033 y emitimos solo la 034.
    CHECK (
        (recibido_id IS NOT NULL AND direccion = 'emitido' AND tipo <> '034')
        OR (documento_id IS NOT NULL AND direccion = 'recibido' AND tipo <> '034')
        OR (documento_id IS NOT NULL AND direccion = 'emitido' AND tipo = '034')
    ),
    CHECK ((llave_ar IS NULL) = (sha256_ar IS NULL)),
    CHECK (num_nulls(archivo_anio, archivo_consecutivo, archivo_nombre) IN (0, 3)),
    CHECK (archivo_nombre IS NULL OR direccion = 'emitido')
);
-- LGC01: un solo evento vigente (no rechazado) por tipo y factura.
CREATE UNIQUE INDEX eventos_radian_vigente_documento ON eventos_radian (documento_id, tipo)
    WHERE documento_id IS NOT NULL AND estado <> 'rechazado';
CREATE UNIQUE INDEX eventos_radian_vigente_recibido ON eventos_radian (recibido_id, tipo)
    WHERE recibido_id IS NOT NULL AND estado <> 'rechazado';
CREATE UNIQUE INDEX eventos_radian_numero ON eventos_radian (emisor_id, numero)
    WHERE direccion = 'emitido';

-- Máquina de estados de un evento emitido (como la de `documentos`):
-- firmado -> enviado -> aceptado | rechazado | incierto;
-- incierto -> enviado | aceptado | rechazado. Lo demás es inmutable.
CREATE FUNCTION eventos_radian_controlar_cambio() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.emisor_id <> OLD.emisor_id OR NEW.direccion <> OLD.direccion
       OR NEW.documento_id IS DISTINCT FROM OLD.documento_id
       OR NEW.recibido_id IS DISTINCT FROM OLD.recibido_id
       OR NEW.tipo <> OLD.tipo OR NEW.numero <> OLD.numero OR NEW.cude <> OLD.cude
       OR NEW.emitido_en <> OLD.emitido_en OR NEW.concepto IS DISTINCT FROM OLD.concepto
       OR NEW.llave_xml <> OLD.llave_xml OR NEW.sha256_xml <> OLD.sha256_xml
       OR NEW.creado_en <> OLD.creado_en
       OR (OLD.llave_ar IS NOT NULL AND NEW.llave_ar IS DISTINCT FROM OLD.llave_ar)
       OR (OLD.sha256_ar IS NOT NULL AND NEW.sha256_ar IS DISTINCT FROM OLD.sha256_ar)
       OR (OLD.archivo_nombre IS NOT NULL AND (
               NEW.archivo_nombre IS DISTINCT FROM OLD.archivo_nombre
            OR NEW.archivo_anio IS DISTINCT FROM OLD.archivo_anio
            OR NEW.archivo_consecutivo IS DISTINCT FROM OLD.archivo_consecutivo)) THEN
        RAISE EXCEPTION 'evento RADIAN inmutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.estado IS DISTINCT FROM OLD.estado AND NOT (
           (OLD.estado = 'firmado' AND NEW.estado = 'enviado')
        OR (OLD.estado = 'enviado' AND NEW.estado IN ('aceptado', 'rechazado', 'incierto'))
        OR (OLD.estado = 'incierto' AND NEW.estado IN ('enviado', 'aceptado', 'rechazado'))
    ) THEN
        RAISE EXCEPTION 'transición de evento inválida: % -> %', OLD.estado, NEW.estado
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.actualizado_en := now();
    RETURN NEW;
END
$$;
CREATE TRIGGER eventos_radian_controlar_cambio BEFORE UPDATE ON eventos_radian
    FOR EACH ROW EXECUTE FUNCTION eventos_radian_controlar_cambio();

CREATE FUNCTION eventos_radian_estado_inicial() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.direccion = 'emitido' AND NEW.estado <> 'firmado' THEN
        RAISE EXCEPTION 'un evento emitido nace firmado' USING ERRCODE = 'check_violation';
    END IF;
    -- El objetivo debe ser del mismo emisor.
    IF NEW.documento_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM documentos WHERE id = NEW.documento_id AND emisor_id = NEW.emisor_id) THEN
        RAISE EXCEPTION 'evento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.recibido_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM documentos_recibidos WHERE id = NEW.recibido_id AND emisor_id = NEW.emisor_id) THEN
        RAISE EXCEPTION 'evento de otro emisor' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER eventos_radian_estado_inicial BEFORE INSERT ON eventos_radian
    FOR EACH ROW EXECUTE FUNCTION eventos_radian_estado_inicial();

-- `cbc:ID` de los eventos que emite cada emisor (AAD05: consecutivo propio,
-- no se repite entre tipos). No es fiscal: un hueco no importa.
CREATE TABLE consecutivos_evento (
    emisor_id  uuid PRIMARY KEY REFERENCES emisores (id),
    ultimo     bigint NOT NULL CHECK (ultimo >= 1)
);
-- El consecutivo solo avanza (un retroceso repetiría números: AAD05b).
CREATE FUNCTION consecutivos_evento_avanzar() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.emisor_id <> OLD.emisor_id OR NEW.ultimo <= OLD.ultimo THEN
        RAISE EXCEPTION 'el consecutivo de eventos solo avanza' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER consecutivos_evento_avanzar BEFORE UPDATE ON consecutivos_evento
    FOR EACH ROW EXECUTE FUNCTION consecutivos_evento_avanzar();

-- Outbox: objetivo genérico.
ALTER TABLE outbox ALTER COLUMN documento_id DROP NOT NULL;
ALTER TABLE outbox
    ADD COLUMN evento_radian_id uuid REFERENCES eventos_radian (id),
    ADD COLUMN recibido_id uuid REFERENCES documentos_recibidos (id),
    ADD COLUMN emisor_id uuid REFERENCES emisores (id);
UPDATE outbox o SET emisor_id = d.emisor_id FROM documentos d WHERE d.id = o.documento_id;
ALTER TABLE outbox ALTER COLUMN emisor_id SET NOT NULL;
ALTER TABLE outbox DROP CONSTRAINT outbox_evento_check;
ALTER TABLE outbox
    ADD CONSTRAINT outbox_evento_check CHECK (evento IN (
        'enviar_dian', 'consultar_estado', 'entregar_adquirente',
        'aceptacion_tacita', 'enviar_evento', 'validar_recibido')),
    ADD CONSTRAINT outbox_un_objetivo CHECK (num_nonnulls(documento_id, evento_radian_id, recibido_id) = 1),
    ADD CONSTRAINT outbox_objetivo_del_evento CHECK (
        (evento IN ('enviar_dian', 'consultar_estado', 'entregar_adquirente', 'aceptacion_tacita')
            AND documento_id IS NOT NULL)
        OR (evento = 'enviar_evento' AND evento_radian_id IS NOT NULL)
        OR (evento = 'validar_recibido' AND recibido_id IS NOT NULL));
CREATE UNIQUE INDEX outbox_un_pendiente_por_evento_radian ON outbox (evento_radian_id, evento)
    WHERE completado_en IS NULL AND fallido_en IS NULL AND evento_radian_id IS NOT NULL;
CREATE UNIQUE INDEX outbox_un_pendiente_por_recibido ON outbox (recibido_id, evento)
    WHERE completado_en IS NULL AND fallido_en IS NULL AND recibido_id IS NOT NULL;
-- Gauge `fe_outbox_fallidos{evento}`: sin recorrer toda la tabla.
CREATE INDEX outbox_fallidos ON outbox (evento, fallido_en) WHERE fallido_en IS NOT NULL;

-- `emisor_id` del outbox: siempre el del objetivo (el que inserta no lo
-- elige; los INSERT existentes no lo mencionan).
CREATE FUNCTION outbox_emisor() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.documento_id IS NOT NULL THEN
        SELECT emisor_id INTO NEW.emisor_id FROM documentos WHERE id = NEW.documento_id;
    ELSIF NEW.evento_radian_id IS NOT NULL THEN
        SELECT emisor_id INTO NEW.emisor_id FROM eventos_radian WHERE id = NEW.evento_radian_id;
    ELSIF NEW.recibido_id IS NOT NULL THEN
        SELECT emisor_id INTO NEW.emisor_id FROM documentos_recibidos WHERE id = NEW.recibido_id;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER outbox_emisor BEFORE INSERT ON outbox
    FOR EACH ROW EXECUTE FUNCTION outbox_emisor();
-- Ni el objetivo ni el emisor cambian después.
CREATE FUNCTION outbox_objetivo_inmutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = fe, pg_temp AS $$
BEGIN
    IF NEW.documento_id IS DISTINCT FROM OLD.documento_id
       OR NEW.evento_radian_id IS DISTINCT FROM OLD.evento_radian_id
       OR NEW.recibido_id IS DISTINCT FROM OLD.recibido_id
       OR NEW.emisor_id IS DISTINCT FROM OLD.emisor_id
       OR NEW.evento IS DISTINCT FROM OLD.evento THEN
        RAISE EXCEPTION 'objetivo del outbox inmutable' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER outbox_objetivo_inmutable BEFORE UPDATE ON outbox
    FOR EACH ROW EXECUTE FUNCTION outbox_objetivo_inmutable();

CREATE INDEX eventos_radian_documento ON eventos_radian (documento_id) WHERE documento_id IS NOT NULL;
CREATE INDEX eventos_radian_recibido ON eventos_radian (recibido_id) WHERE recibido_id IS NOT NULL;

REVOKE ALL ON documentos_recibidos, eventos_radian, consecutivos_evento FROM PUBLIC;

-- fe_api: recibe documentos, registra eventos (emitidos por el ERP sobre
-- documentos recibidos y recibidos del adquirente) y los encola.
GRANT SELECT, INSERT ON documentos_recibidos TO fe_api;
GRANT SELECT, INSERT ON eventos_radian TO fe_api;
GRANT SELECT, INSERT, UPDATE (ultimo) ON consecutivos_evento TO fe_api;

-- fe_worker: valida recibidos con la DIAN, transmite eventos, emite la 034.
GRANT SELECT ON documentos_recibidos TO fe_worker;
GRANT UPDATE (estado, codigo_dian, actualizado_en) ON documentos_recibidos TO fe_worker;
GRANT SELECT, INSERT ON eventos_radian TO fe_worker;
GRANT UPDATE (estado, codigo_dian, llave_ar, sha256_ar, archivo_anio, archivo_consecutivo,
               archivo_nombre, actualizado_en) ON eventos_radian TO fe_worker;
GRANT SELECT, INSERT, UPDATE (ultimo) ON consecutivos_evento TO fe_worker;
