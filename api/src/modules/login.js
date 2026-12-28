import { Router } from 'express';
import { z } from 'zod';
import { secondFactorSchema } from '../lib/credentials.js';
import { clientOf } from '../lib/device.js';
import { conflict, unauthorized } from '../lib/errors.js';
import { recordEvent } from '../lib/events.js';
import { attemptChallenge, consumeOneTimeToken, issueOneTimeToken, oneTimeTokenPattern } from '../lib/one-time-tokens.js';
import { authenticationResponseSchema } from '../lib/passkeys.js';
import { createSession, revokeByRefreshToken, rotateRefreshToken } from '../lib/sessions.js';
import { limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';

/** Métodos con que se autenticó la persona (RFC 8176). */
export const MFA_METHODS = ['pwd', 'otp', 'mfa'];
const PASSKEY_METHODS = ['pop', 'mfa'];

const loginBody = z.strictObject({
  email: z.email().max(254).toLowerCase(),
  password: z.string().min(1).max(128),
});
const mfaBody = z.strictObject({
  challenge: z.string().regex(oneTimeTokenPattern, 'Desafío no válido'),
  code: secondFactorSchema,
});

const passkeyBody = z.strictObject({ response: authenticationResponseSchema });

const WRONG_CREDENTIALS = 'Correo o contraseña incorrectos';
const WRONG_CODE = 'El código no es correcto o venció';

export function loginRouter({ db, config, credentials, sessionCookie, mail, passkeys }) {
  const router = Router();
  const throttle = (name) => limiter({ db, name, limit: config.loginRateLimit, minutes: 15 });

  async function openSession(tx, user, amr, client) {
    await credentials.clearFailures(tx, user.email, client);
    const session = await createSession(tx, { userId: user.id, amr, client });
    await recordEvent(tx, user.id, 'login.succeeded', client);
    if (session.newDevice) await mail.enqueue(tx, user.email, 'newDevice', client);
    return session;
  }

  router.post('/login', throttle('login'), validate({ body: loginBody }), async (req, res) => {
    const { email, password } = req.valid.body;
    const client = clientOf(req);
    const user = await credentials.checkPassword(email, password, client);
    if (!user) throw unauthorized(WRONG_CREDENTIALS);

    if (user.mfaEnabled) {
      // Los intentos fallidos no se reinician hasta completar el segundo factor. Si no, quien
      // conozca la contraseña podría probar códigos sin límite pidiendo desafíos nuevos.
      const challenge = await db.transaction(async (tx) => {
        await credentials.confirmUnchanged(tx, user);
        return issueOneTimeToken(tx, 'mfa', { userId: user.id });
      });
      return res.json({ mfaRequired: true, challenge });
    }
    const session = await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      return openSession(tx, user, ['pwd'], client);
    });
    await sessionCookie.respond(res, session);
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
      await credentials.confirmUnchanged(tx, user);
      if (!(await consumeOneTimeToken(tx, 'mfa', challenge))) throw unauthorized('Vuelve a iniciar sesión');
      if (method === 'recovery_code') await recordEvent(tx, user.id, 'mfa.recovery_code_used', client);
      return openSession(tx, user, MFA_METHODS, client);
    });
    await sessionCookie.respond(res, session);
  });

  router.post('/login/passkey/options', throttle('passkey-options'), async (_req, res) => {
    res.json(await passkeys.authenticationOptions());
  });

  // No considera el bloqueo por contraseñas fallidas: una firma no se adivina, y así quien bloquee
  // una cuenta a propósito no deja fuera a su dueño.
  router.post('/login/passkey', throttle('passkey'), validate({ body: passkeyBody }), async (req, res) => {
    const verified = await passkeys.verifyAuthentication(req.valid.body.response);
    if (!verified) throw unauthorized('No se pudo comprobar la passkey. Vuelve a intentarlo.');
    const user = await credentials.byId(verified.userId);
    const session = await db.transaction((tx) => openSession(tx, user, PASSKEY_METHODS, clientOf(req)));
    await sessionCookie.respond(res, session);
  });

  router.post('/token/refresh', async (req, res) => {
    const token = sessionCookie.read(req);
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

    if (result.status === 'ok') return sessionCookie.respond(res, result);
    if (result.status === 'race') {
      throw conflict('La sesión se acaba de renovar desde otra pestaña. Reintenta.', 'refresh_race');
    }
    sessionCookie.clear(res);
    if (result.status === 'reused') {
      req.log.warn({ userId: result.userId }, 'token de refresco reutilizado: sesión cerrada');
    }
    throw unauthorized('Tu sesión se cerró');
  });

  router.post('/logout', async (req, res) => {
    const token = sessionCookie.read(req);
    if (token) {
      await db.transaction(async (tx) => {
        const closed = await revokeByRefreshToken(tx, token);
        if (closed) await recordEvent(tx, closed.userId, 'session.logout', clientOf(req));
      });
    }
    sessionCookie.clear(res);
    res.status(204).end();
  });

  return router;
}
