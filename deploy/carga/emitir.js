// Prueba de carga de la API (k6): POST /v1/facturas a tasa constante.
//
// Meta (requisitos, Fase 6): recepción y encolado con p99 < 30 ms a
// 200 req/s y errores < 0,1 %. Lo corre deploy/carga/carga.sh dentro de la
// red aislada del proyecto fe-carga (nunca contra la DIAN real).
//
// Variables: FE_API_URL, FE_TOKEN_ARCHIVO (tokens ficticios, uno por línea),
// FE_CARGA_RPS (200), FE_CARGA_DURACION (3m), FE_CARGA_CALENTAMIENTO (20s),
// FE_CARGA_LINEAS (1), FE_CARGA_CORRIDA (prefijo de las Idempotency-Key).
import http from 'k6/http';
import { check } from 'k6';
import exec from 'k6/execution';

const URL = __ENV.FE_API_URL || 'http://fe-api:8080';
// Un token por emisor (FE_CARGA_EMISORES en carga.sh): la carga se reparte
// en turno rotativo.
const TOKENS = open(__ENV.FE_TOKEN_ARCHIVO || '/run/secrets/fe_api_token')
  .split('\n')
  .map((t) => t.trim())
  .filter((t) => t.length > 0);
const RPS = parseInt(__ENV.FE_CARGA_RPS || '200', 10);
const DURACION = __ENV.FE_CARGA_DURACION || '3m';
const CALENTAMIENTO = __ENV.FE_CARGA_CALENTAMIENTO || '20s';
const LINEAS = parseInt(__ENV.FE_CARGA_LINEAS || '1', 10);
const CORRIDA = __ENV.FE_CARGA_CORRIDA || `${Date.now()}`;

export const options = {
  discardResponseBodies: true,
  scenarios: {
    // Conexiones, pools y cachés en caliente; fuera de los umbrales.
    calentamiento: {
      executor: 'constant-arrival-rate',
      rate: Math.max(1, Math.floor(RPS / 4)),
      timeUnit: '1s',
      duration: CALENTAMIENTO,
      preAllocatedVUs: 20,
      maxVUs: 100,
      tags: { fase: 'calentamiento' },
    },
    emitir: {
      executor: 'constant-arrival-rate',
      rate: RPS,
      timeUnit: '1s',
      duration: DURACION,
      startTime: CALENTAMIENTO,
      preAllocatedVUs: 100,
      maxVUs: 600,
      tags: { fase: 'medicion' },
    },
  },
  thresholds: {
    'http_req_duration{fase:medicion}': ['p(99)<30'],
    'http_req_failed{fase:medicion}': ['rate<0.001'],
    'checks{fase:medicion}': ['rate>0.999'],
    // Si k6 no logra sostener la tasa (VUs agotados), la prueba no vale.
    'dropped_iterations{fase:medicion}': ['count==0'],
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'p(99.9)', 'max'],
};

// Datos ficticios.
const lineas = [];
for (let i = 0; i < LINEAS; i++) {
  lineas.push({
    descripcion: `Servicio de carga ${i + 1}`,
    cantidad: '1',
    unidad: '94',
    precio_unitario: '100000.00',
    descuentos_cargos: [],
    impuestos: [{ tributo: '01', tarifa: { porcentaje: '19' } }],
  });
}
const CUERPO = JSON.stringify({
  tipo: '01',
  operacion: '10',
  prefijo: 'SETP',
  adquirente: {
    tipo_organizacion: '2',
    identificacion: { tipo: '13', numero: '1098765432' },
    razon_social: 'Adquirente Ficticio de Carga',
    regimen: 'ZZ',
    responsabilidades: ['R-99-PN'],
    correo: 'adquirente.carga@example.com',
  },
  medios_pago: [{ forma: '1', medio: '10' }],
  notas: ['Factura de la prueba de carga'],
  documento: {
    lineas,
    descuentos_cargos: [],
    anticipos: [],
    retenciones: [],
    redondeo: '0',
  },
});

export default function () {
  // Llave única por iteración en toda la prueba.
  const llave = `carga-${CORRIDA}-${exec.scenario.name}-${exec.scenario.iterationInTest}`;
  const r = http.post(`${URL}/v1/facturas`, CUERPO, {
    headers: {
      authorization: `Bearer ${TOKENS[exec.scenario.iterationInTest % TOKENS.length]}`,
      'content-type': 'application/json',
      'idempotency-key': llave,
    },
    tags: { ruta: '/v1/facturas' },
    timeout: '10s',
  });
  check(r, { 'creada (201)': (x) => x.status === 201 });
}
