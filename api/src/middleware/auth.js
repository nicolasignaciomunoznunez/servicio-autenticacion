import { z } from 'zod';
import { secondFactorSchema } from '../lib/credentials.js';
import { clientOf } from '../lib/device.js';
import { badRequest, unauthorized } from '../lib/errors.js';

/**
 * Exige un token de acceso válido y que su sesión siga abierta. Otros servicios verifican solo la
 * firma; aquí se consulta la base para que cerrar una sesión tenga efecto inmediato.
 */
export const requireAuth = ({ db, accessTokens }) => async (req, _res, next) => {
  const [scheme, token] = (req.get('authorization') ?? '').split(' ');
  const payload = scheme.toLowerCase() === 'bearer' && token ? await accessTokens.verify(token) : null;
  if (!payload) throw unauthorized();
  const session = await db.one(
    `SELECT s.id AS "sessionId", s.amr, u.id, u.email, u.created_at AS "createdAt"
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > now()`,
    [payload.sid, payload.sub],
  );
  if (!session) throw unauthorized('Tu sesión se cerró');
  const { sessionId, amr, ...user } = session;
  req.auth = { sessionId, amr, user };
  next();
};

export const reauthBody = z.strictObject({
  password: z.string().min(1).max(128),
  code: secondFactorSchema.optional(),
});

/**
 * Los cambios delicados piden de nuevo las credenciales: un token de acceso robado no basta para
 * quitar el segundo factor ni para apropiarse de la cuenta.
 */
export const createReauthenticate = ({ db, credentials }) => async (req) => {
  const { password, code } = req.valid.body;
  const client = clientOf(req);
  const user = await credentials.checkPassword(req.auth.user.email, password, client);
  if (!user) throw badRequest('La contraseña no es correcta');
  if (user.mfaEnabled) {
    if (!code) throw badRequest('Falta el código de verificación', [{ field: 'code', message: 'Obligatorio' }]);
    if (!(await credentials.checkSecondFactor(user, code, client))) {
      throw badRequest('El código no es correcto o venció');
    }
  }
  await db.transaction((tx) => credentials.clearFailures(tx, user.email, client));
  return { user, client };
};
