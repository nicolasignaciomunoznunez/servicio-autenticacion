export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error?.message ?? 'No se pudo conectar con el servidor');
    this.status = status;
    this.code = body?.error?.code;
    this.details = body?.error?.details ?? [];
  }
}

// El token de acceso vive solo en memoria y dura minutos. El de refresco está en una cookie
// HttpOnly que este código no puede leer.
let accessToken = null;
let refreshing = null;
let onSignedOut = () => {};

export const setAccessToken = (token) => (accessToken = token);
export const whenSignedOut = (callback) => (onSignedOut = callback);

async function send(path, { method = 'GET', body } = {}) {
  let response;
  try {
    response = await fetch(`/v1${path}`, {
      method,
      headers: {
        ...(body && { 'Content-Type': 'application/json' }),
        ...(accessToken && { Authorization: `Bearer ${accessToken}` }),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0);
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new ApiError(response.status, data);
  return data;
}

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function renew(attempt = 0) {
  try {
    setAccessToken((await send('/token/refresh', { method: 'POST' })).accessToken);
  } catch (error) {
    // Otra pestaña renovó primero: la cookie ya cambió y basta con reintentar.
    if (error.code !== 'refresh_race' || attempt === 3) throw error;
    await wait(200 * (attempt + 1));
    return renew(attempt + 1);
  }
}

/** Renueva una sola vez aunque lo pidan varias consultas, y de a una pestaña por vez. */
export function refresh() {
  const exclusive = navigator.locks ? (task) => navigator.locks.request('refresh', task) : (task) => task();
  refreshing ??= exclusive(() => renew()).finally(() => (refreshing = null));
  return refreshing;
}

/** Consulta autenticada: si el token venció, lo renueva y repite la consulta. */
export async function api(path, options) {
  try {
    return await send(path, options);
  } catch (error) {
    if (error.status !== 401) throw error;
  }
  try {
    await refresh();
    return await send(path, options);
  } catch (error) {
    if (error.status === 401) {
      setAccessToken(null);
      onSignedOut();
    }
    throw error;
  }
}

/** Consulta pública: un 401 aquí es una respuesta, no una sesión vencida. */
export const publicApi = (path, body) => send(path, { method: 'POST', body });
