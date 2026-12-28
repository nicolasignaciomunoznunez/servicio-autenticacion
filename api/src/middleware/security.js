import { createHash } from 'node:crypto';
import helmet from 'helmet';
import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { forbidden, HttpError } from '../lib/errors.js';

/** Para la API: solo responde JSON, así que el navegador no necesita permiso para cargar nada. */
export const securityHeaders = ({ cookieSecure }) =>
  helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'none'"] },
    },
    strictTransportSecurity: cookieSecure,
  });

/** Para la interfaz: solo archivos propios, sin scripts ni estilos en línea. */
export const pageHeaders = helmet.contentSecurityPolicy({
  useDefaults: false,
  directives: {
    defaultSrc: ["'none'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'"],
    imgSrc: ["'self'"],
    fontSrc: ["'self'"],
    connectSrc: ["'self'"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"],
    baseUri: ["'none'"],
  },
});

/** Solo la aplicación configurada puede leer las respuestas desde un navegador. */
export const cors = (allowedOrigin) => (req, res, next) => {
  res.vary('Origin');
  if (req.get('origin') === allowedOrigin) {
    res.set({
      'Access-Control-Allow-Origin': allowedOrigin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Expose-Headers': 'RateLimit, RateLimit-Policy, Retry-After',
    });
    if (req.method === 'OPTIONS') {
      return res
        .set({
          'Access-Control-Allow-Methods': 'GET, POST, DELETE',
          'Access-Control-Allow-Headers': 'Authorization, Content-Type',
          'Access-Control-Max-Age': '600',
        })
        .status(204)
        .end();
    }
  }
  next();
};

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Segunda barrera contra CSRF, además de SameSite=Strict. Los navegadores envían Origin en toda
 * escritura; un cliente sin Origin no es un navegador y no tiene cookies ajenas que aprovechar.
 */
export const csrfGuard = (allowedOrigin) => (req, _res, next) => {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.get('origin');
  const site = req.get('sec-fetch-site');
  if ((origin && origin !== allowedOrigin) || (!origin && site && site !== 'same-origin')) {
    throw forbidden('Origen no permitido', 'bad_origin');
  }
  next();
};

/** Contadores en PostgreSQL: el límite se respeta aunque haya varias instancias del servicio. */
class PostgresStore {
  localKeys = false;

  constructor(db, name) {
    this.db = db;
    this.prefix = `${name}:`;
  }

  init({ windowMs }) {
    this.windowMs = windowMs;
  }

  // La clave se guarda resumida: puede ser un correo, y con tabla propia no hace falta leerla.
  key(value) {
    return this.prefix + createHash('sha256').update(value).digest('base64url');
  }

  async increment(value) {
    const row = await this.db.one(
      `INSERT INTO rate_limits AS r (key, hits, reset_at)
       VALUES ($1, 1, now() + $2 * interval '1 millisecond')
       ON CONFLICT (key) DO UPDATE
         SET hits = CASE WHEN r.reset_at <= now() THEN 1 ELSE r.hits + 1 END,
             reset_at = CASE WHEN r.reset_at <= now() THEN excluded.reset_at ELSE r.reset_at END
       RETURNING hits, reset_at AS "resetAt"`,
      [this.key(value), this.windowMs],
    );
    return { totalHits: row.hits, resetTime: row.resetAt };
  }

  async decrement(value) {
    await this.db.run('UPDATE rate_limits SET hits = hits - 1 WHERE key = $1 AND hits > 0', [this.key(value)]);
  }

  async resetKey(value) {
    await this.db.run('DELETE FROM rate_limits WHERE key = $1', [this.key(value)]);
  }
}

export const byIp = (req) => ipKeyGenerator(req.ip);

export const limiter = ({ limit, minutes, db, name, key = byIp }) =>
  rateLimit({
    limit,
    windowMs: minutes * 60_000,
    keyGenerator: key,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    // El límite general vive en memoria: es solo una contención y no justifica una consulta por solicitud.
    ...(db && { store: new PostgresStore(db, name) }),
    handler: (_req, _res, next) =>
      next(new HttpError(429, 'rate_limited', 'Demasiados intentos. Espera unos minutos.')),
  });
