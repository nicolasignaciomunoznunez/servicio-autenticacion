import { Router } from 'express';
import { z } from 'zod';
import { clientOf } from '../lib/device.js';
import { badRequest } from '../lib/errors.js';
import { recordEvent } from '../lib/events.js';
import { consumeOneTimeToken, issueOneTimeToken, oneTimeTokenPattern } from '../lib/one-time-tokens.js';
import { hashPassword, newPasswordSchema } from '../lib/passwords.js';
import { revokeSessions } from '../lib/sessions.js';
import { byIp, limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';

const emailBody = z.strictObject({ email: z.email('Escribe un correo válido').max(254).toLowerCase() });
const tokenBody = z.strictObject({
  token: z.string().regex(oneTimeTokenPattern, 'Enlace no válido'),
  password: newPasswordSchema,
});

const INVALID_LINK = 'El enlace no es válido o venció. Pide uno nuevo.';

/** Rutas públicas de registro y recuperación. Nunca revelan si un correo tiene cuenta. */
export function accountRouter({ db, config, mail, checkBreached, credentials }) {
  const router = Router();
  const perIp = (name) => limiter({ db, name, limit: config.loginRateLimit, minutes: 15 });
  // Para que nadie llene de correos la bandeja de otra persona. El límite bajo es por correo e IP, así
  // quien lo agota no deja sin recuperación al dueño; el total, más alto, frena a quien use varias.
  const perEmail = (name) => [
    limiter({
      db, name, limit: config.emailRateLimit, minutes: 60, key: (req) => `${req.valid.body.email} ${byIp(req)}`,
    }),
    limiter({
      db, name: `${name}-total`, limit: config.emailRateLimit * 4, minutes: 60, key: (req) => req.valid.body.email,
    }),
  ];
  const accepted = (res) =>
    res.status(202).json({ message: 'Si corresponde, te enviamos un correo con los pasos a seguir.' });

  /**
   * El registro parte solo con el correo, y la contraseña se elige desde el enlace. Así nadie puede
   * dejar creada una cuenta con el correo de otra persona y una contraseña que él conoce.
   */
  router.post(
    '/registration',
    perIp('registration'),
    validate({ body: emailBody }),
    perEmail('registration-email'),
    async (req, res) => {
      const { email } = req.valid.body;
      await db.transaction(async (tx) => {
        const exists = await tx.one('SELECT 1 FROM users WHERE email = $1', [email]);
        if (exists) return mail.enqueue(tx, email, 'alreadyRegistered');
        const token = await issueOneTimeToken(tx, 'registration', { email });
        await mail.enqueue(tx, email, 'registration', { token });
      });
      accepted(res);
    },
  );

  router.post(
    '/registration/complete',
    perIp('registration-complete'),
    validate({ body: tokenBody }),
    async (req, res) => {
      const { token, password } = req.valid.body;
      await checkBreached(password);
      const passwordHash = await hashPassword(password);
      await db.transaction(async (tx) => {
        const link = await consumeOneTimeToken(tx, 'registration', token);
        const user =
          link &&
          (await tx.one(
            'INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id',
            [link.email, passwordHash],
          ));
        if (!user) throw badRequest(INVALID_LINK);
        await recordEvent(tx, user.id, 'account.created', clientOf(req));
      });
      res.status(201).json({ message: 'Cuenta creada. Ya puedes iniciar sesión.' });
    },
  );

  router.post(
    '/password/forgot',
    perIp('forgot'),
    validate({ body: emailBody }),
    perEmail('forgot-email'),
    async (req, res) => {
      const { email } = req.valid.body;
      await db.transaction(async (tx) => {
        const user = await tx.one('SELECT id FROM users WHERE email = $1', [email]);
        // Se avisa igual: ayuda a quien usó otro correo, y la respuesta tarda lo mismo en ambos casos.
        if (!user) return mail.enqueue(tx, email, 'noAccount');
        const token = await issueOneTimeToken(tx, 'password_reset', { userId: user.id });
        await mail.enqueue(tx, email, 'passwordReset', { token });
      });
      accepted(res);
    },
  );

  // No inicia sesión: si la cuenta tiene segundo factor, igual habrá que presentarlo al entrar.
  router.post('/password/reset', perIp('reset'), validate({ body: tokenBody }), async (req, res) => {
    const { token, password } = req.valid.body;
    await checkBreached(password);
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
      const link = await consumeOneTimeToken(tx, 'password_reset', token);
      if (!link) throw badRequest(INVALID_LINK);
      const client = clientOf(req);
      const { email } = await changePassword(tx, { userId: link.userId, passwordHash, mail, client, type: 'password.reset' });
      await revokeSessions(tx, { userId: link.userId, reason: 'password_changed' });
      // Quien demostró control del correo recupera el acceso aunque la cuenta estuviera bloqueada.
      await credentials.clearFailures(tx, email, client);
    });
    res.status(204).end();
  });

  return router;
}

/** Cambia la contraseña. Quien llama debe además cerrar las sesiones, por si la cuenta fue comprometida. */
export async function changePassword(tx, { userId, passwordHash, mail, client, type }) {
  const { email } = await tx.one('UPDATE users SET password_hash = $2 WHERE id = $1 RETURNING email', [
    userId, passwordHash,
  ]);
  // También anula enlaces y desafíos de MFA obtenidos con la contraseña anterior.
  await tx.run('DELETE FROM one_time_tokens WHERE user_id = $1', [userId]);
  await recordEvent(tx, userId, type, client);
  await mail.enqueue(tx, email, 'passwordChanged');
  return { email };
}
