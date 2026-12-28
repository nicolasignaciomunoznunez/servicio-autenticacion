import { Router } from 'express';
import { z } from 'zod';
import { ACCESS_SECONDS } from '../lib/access-tokens.js';
import { clientOf } from '../lib/device.js';
import { conflict, unauthorized } from '../lib/errors.js';
import { recordEvent } from '../lib/events.js';
import { attemptChallenge, consumeOneTimeToken, issueOneTimeToken, oneTimeTokenPattern } from '../lib/one-time-tokens.js';
import { createSession, revokeByRefreshToken, rotateRefreshToken, SESSION_DAYS } from '../lib/sessions.js';
import { limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';

/** Métodos con que se autenticó la persona (RFC 8176). */
export const MFA_METHODS = ['pwd', 'otp', 'mfa'];

export const secondFactorSchema = z
  .string()
  .regex(/^(\d{6}|[A-Za-z2-7]{5}-?[A-Za-z2-7]{5})$/, 'Escribe los 6 dígitos o un código de recuperación');

const loginBody = z.strictObject({
  email: z.email().max(254).toLowerCase(),
  password: z.string().min(1).max(128),
});
const mfaBody = z.strictObject({
  challenge: z.string().regex(oneTimeTokenPattern, 'Desafío no válido'),
  code: secondFactorSchema,
});

const WRONG_CREDENTIALS = 'Correo o contraseña incorrectos';
const WRONG_CODE = 'El código no es correcto o venció';

export function loginRouter({ db, config, credentials, accessTokens, mail }) {
  const router = Router();
  const throttle = (name) => limiter({ db, name, limit: config.loginRateLimit, minutes: 15 });

  // El prefijo __Host- impide que un subdominio fije la cookie, pero exige HTTPS.
  const cookieName = config.cookieSecure ? '__Host-refresh' : 'refresh';
  const cookieOptions = { httpOnly: true, secure: config.cookieSecure, sameSite: 'strict', path: '/' };

  const refreshTokenOf = (req) => {
    const token = req.cookies[cookieName];
    return typeof token === 'string' && oneTimeTokenPattern.test(token) ? token : null;
  };

  /** El token de refresco va solo en la cookie, fuera del alcance de JavaScript. */
  async function respond(res, session) {
    const accessToken = await accessTokens.issue(session);
    res.cookie(cookieName, session.refreshToken, { ...cookieOptions, maxAge: SESSION_DAYS * 86_400_000 });
    res.json({ accessToken, tokenType: 'Bearer', expiresIn: ACCESS_SECONDS });
  }

  async function openSession(tx, user, amr, client) {
    await credentials.resetFailures(tx, user.id);
    const session = await createSession(tx, { userId: user.id, amr, client });
    await recordEvent(tx, user.id, 'login.succeeded', client);
    if (session.newDevice) await mail.enqueue(tx, user.email, 'newDevice', client);
    return session;
  }

  router.post('/login', throttle('login'), validate({ body: loginBody }), async (req, res) => {
    const { email, password } = req.valid.body;
    const client = clientOf(req);
    const user = await credentials.checkPassword({ email }, password, client);
    if (!user) throw unauthorized(WRONG_CREDENTIALS);

    if (user.mfaEnabled) {
      // Los intentos fallidos no se reinician hasta completar el segundo factor. Si no, quien
      // conozca la contraseña podría probar códigos sin límite pidiendo desafíos nuevos.
      const challenge = await issueOneTimeToken(db, 'mfa', { userId: user.id });
      return res.json({ mfaRequired: true, challenge });
    }
    await respond(res, await db.transaction((tx) => openSession(tx, user, ['pwd'], client)));
  });

  router.post('/login/mfa', throttle('mfa'), validate({ body: mfaBody }), async (req, res) => {
    const { challenge, code } = req.valid.body;
    const client = clientOf(req);
    const attempt = await attemptChallenge(db, challenge);
    if (!attempt) throw unauthorized('Vuelve a iniciar sesión');

    const user = await credentials.byId(attempt.userId);
    const method = await credentials.checkSecondFactor(user, code, client);
    if (!method) throw unauthorized(WRONG_CODE);

    const session = await db.transaction(async (tx) => {
      if (!(await consumeOneTimeToken(tx, 'mfa', challenge))) throw unauthorized('Vuelve a iniciar sesión');
      if (method === 'recovery_code') await recordEvent(tx, user.id, 'mfa.recovery_code_used', client);
      return openSession(tx, user, MFA_METHODS, client);
    });
    await respond(res, session);
  });

  router.post('/token/refresh', async (req, res) => {
    const token = refreshTokenOf(req);
    if (!token) throw unauthorized();
    const client = clientOf(req);

    const result = await db.transaction(async (tx) => {
      const outcome = await rotateRefreshToken(tx, token, client);
      if (outcome.status === 'reused') {
        const { email } = await tx.one('SELECT email FROM users WHERE id = $1', [outcome.userId]);
        await mail.enqueue(tx, email, 'sessionStolen', client);
      }
      return outcome;
    });

    if (result.status === 'ok') return respond(res, result);
    if (result.status === 'race') {
      throw conflict('La sesión se acaba de renovar desde otra pestaña. Reintenta.', 'refresh_race');
    }
    res.clearCookie(cookieName, cookieOptions);
    if (result.status === 'reused') {
      req.log.warn({ userId: result.userId }, 'token de refresco reutilizado: sesión cerrada');
    }
    throw unauthorized('Tu sesión se cerró');
  });

  router.post('/logout', async (req, res) => {
    const token = refreshTokenOf(req);
    if (token) {
      await db.transaction(async (tx) => {
        const closed = await revokeByRefreshToken(tx, token);
        if (closed) await recordEvent(tx, closed.userId, 'session.logout', clientOf(req));
      });
    }
    res.clearCookie(cookieName, cookieOptions);
    res.status(204).end();
  });

  return router;
}
