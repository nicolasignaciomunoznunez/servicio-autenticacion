export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message, details) => new HttpError(400, 'bad_request', message, details);
export const unauthorized = (message = 'Debes iniciar sesión') =>
  new HttpError(401, 'unauthorized', message);
export const forbidden = (message = 'No tienes permiso para esta acción', code = 'forbidden') =>
  new HttpError(403, code, message);
export const notFound = (message = 'No encontrado') => new HttpError(404, 'not_found', message);
export const conflict = (message, code = 'conflict') => new HttpError(409, code, message);
