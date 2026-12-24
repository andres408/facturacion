-- Datos FICTICIOS de la prueba de carga (deploy/carga/carga.sh): un emisor
-- de pruebas (ambiente 2) con su rango de facturas. Lo corre el
-- superusuario de la base efímera de la prueba, después de --migrar.
\set ON_ERROR_STOP on
INSERT INTO fe.emisores (id, nit, datos, ambiente, secretos_ref)
VALUES (
  '00000000-0000-4000-8000-00000000ca00', '900000001',
  '{"tipo_organizacion":"1","identificacion":{"tipo":"31","numero":"900000001","dv":2},"razon_social":"Emisor de Carga S.A.S.","regimen":"01","responsabilidades":["O-13"],"direccion":{"pais":"CO","departamento":"11","municipio":"11001","linea":"Cra. 7 # 12-34","codigo_postal":"110111"}}',
  2, 'software-carga')
ON CONFLICT DO NOTHING;
INSERT INTO fe.rangos_numeracion (id, emisor_id, clase, prefijo, resolucion, desde, hasta,
    siguiente, vigencia_desde, vigencia_hasta, clave_tecnica_ref, contingencia)
VALUES (
  '00000000-0000-4000-8000-00000000ca01', '00000000-0000-4000-8000-00000000ca00',
  'factura', 'SETP', '18760000001', 990000000, 995000000, 990000000,
  current_date - 365, current_date + 365, 'rango-carga', false)
ON CONFLICT DO NOTHING;
