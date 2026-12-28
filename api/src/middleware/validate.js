import { z } from 'zod';
import { badRequest } from '../lib/errors.js';

/** Valida params, query y body. Los datos limpios quedan en `req.valid`; lo no declarado se rechaza. */
export const validate = (schemas) => (req, _res, next) => {
  req.valid = {};
  for (const [part, schema] of Object.entries(schemas)) {
    const result = schema.safeParse(req[part] ?? {});
    if (!result.success) {
      throw badRequest(
        'Revisa los datos enviados',
        result.error.issues.map((i) => ({ field: i.path.join('.'), message: i.message })),
      );
    }
    req.valid[part] = result.data;
  }
  next();
};

export const idParams = z.object({ id: z.coerce.number().int().positive().max(Number.MAX_SAFE_INTEGER) });

export const pagination = {
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
};

// LIMIT con parámetros exige texto en las sentencias preparadas de MySQL 8.
export const limitParams = ({ page, pageSize }) => [String(pageSize), String((page - 1) * pageSize)];
