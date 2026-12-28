import { HttpError, notFound } from '../lib/errors.js';

export const notFoundHandler = () => {
  throw notFound();
};

// eslint-disable-next-line no-unused-vars -- Express reconoce el manejador por sus cuatro parámetros
export function errorHandler(error, req, res, _next) {
  if (error instanceof HttpError) {
    return res.status(error.status).json({
      error: { code: error.code, message: error.message, details: error.details },
    });
  }
  // Errores de express.json: cuerpo demasiado grande o JSON mal formado.
  if (error.type && error.status >= 400 && error.status < 500) {
    return res.status(error.status).json({
      error: { code: 'bad_body', message: 'No se pudo leer el contenido enviado' },
    });
  }
  // El detalle queda en el registro; al cliente solo le llega un identificador para reportarlo.
  req.log.error({ err: error }, 'error no controlado');
  res.status(500).json({
    error: { code: 'internal', message: 'Ocurrió un error inesperado', requestId: req.id },
  });
}
