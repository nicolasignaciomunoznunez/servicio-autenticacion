import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { clientOf } from '../lib/device.js';
import { badRequest, conflict, notFound } from '../lib/errors.js';
import { recordEvent } from '../lib/events.js';
import { totpContext } from '../lib/credentials.js';
import { hashPassword, newPasswordSchema } from '../lib/passwords.js';
import { replaceSessions, revokeSessions } from '../lib/sessions.js';
import { base32, matchStep, otpauthUri } from '../lib/totp.js';
import { limiter } from '../middleware/security.js';
import { validate } from '../middleware/validate.js';
import { changePassword } from './account.js';
import { MFA_METHODS, secondFactorSchema } from './login.js';

const password = z.string().min(1).max(128);
const code = secondFactorSchema.optional();
const reauthBody = z.strictObject({ password, code });
const passwordBody = z.strictObject({ password, code, newPassword: newPasswordSchema });
const confirmBody = z.strictObject({ code: z.string().regex(/^\d{6}$/, 'Escribe los 6 dígitos') });
const sessionParams = z.object({ id: z.uuid() });
const eventsQuery = z.strictObject({
  before: z.coerce.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

/** Todo lo que una persona puede ver y cambiar de su propia cuenta. Requiere sesión. */
export function meRouter({ db, vault, config, credentials, sessionCookie, mail, checkBreached }) {
  const router = Router();
  const throttle = limiter({
    db, name: 'reauth', limit: config.loginRateLimit, minutes: 15, key: (req) => req.auth.user.id,
  });

  /**
   * Los cambios delicados piden de nuevo las credenciales: un token de acceso robado no basta para
   * quitar el segundo factor ni para apropiarse de la cuenta.
   */
  async function reauthenticate(req) {
    const { password: given, code: secondFactor } = req.valid.body;
    const client = clientOf(req);
    const user = await credentials.checkPassword(req.auth.user.email, given, client);
    if (!user) throw badRequest('La contraseña no es correcta');
    if (user.mfaEnabled) {
      if (!secondFactor) throw badRequest('Falta el código de verificación', [{ field: 'code', message: 'Obligatorio' }]);
      if (!(await credentials.checkSecondFactor(user, secondFactor, client))) {
        throw badRequest('El código no es correcto o venció');
      }
    }
    await db.transaction((tx) => credentials.clearFailures(tx, user.email, client));
    return { user, client };
  }

  router.get('/', async (req, res) => {
    const { user, sessionId, amr } = req.auth;
    const { mfaEnabled } = await credentials.byId(user.id);
    const { left } = await db.one(
      'SELECT count(*)::int AS left FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
      [user.id],
    );
    res.json({ user: { ...user, mfaEnabled, recoveryCodesLeft: left }, session: { id: sessionId, amr } });
  });

  router.get('/events', validate({ query: eventsQuery }), async (req, res) => {
    const { before = null, limit } = req.valid.query;
    const events = await db.many(
      `SELECT id, type, device, ip, created_at AS "createdAt" FROM security_events
        WHERE user_id = $1 AND ($2::bigint IS NULL OR id < $2) ORDER BY id DESC LIMIT $3`,
      [req.auth.user.id, before, limit],
    );
    res.json({ events, next: events.length === limit ? events.at(-1).id : null });
  });

  router.get('/sessions', async (req, res) => {
    const sessions = await db.many(
      `SELECT id, device, ip, amr, created_at AS "createdAt", last_used_at AS "lastUsedAt", id = $2 AS current
         FROM sessions s
        WHERE user_id = $1 AND revoked_at IS NULL
          AND EXISTS (SELECT 1 FROM refresh_tokens t
                       WHERE t.session_id = s.id AND t.used_at IS NULL AND t.expires_at > now())
        ORDER BY last_used_at DESC`,
      [req.auth.user.id, req.auth.sessionId],
    );
    res.json({ sessions });
  });

  router.delete('/sessions/:id', validate({ params: sessionParams }), async (req, res) => {
    const userId = req.auth.user.id;
    await db.transaction(async (tx) => {
      // Filtra también por dueño: una sesión ajena responde igual que una inexistente.
      const closed = await revokeSessions(tx, { userId, sessionId: req.valid.params.id, reason: 'closed_by_user' });
      if (!closed) throw notFound('Esa sesión no existe o ya está cerrada');
      await recordEvent(tx, userId, 'session.closed', clientOf(req));
    });
    res.status(204).end();
  });

  router.post('/sessions/close-others', async (req, res) => {
    const { user, sessionId } = req.auth;
    const closed = await db.transaction(async (tx) => {
      const count = await revokeSessions(tx, { userId: user.id, exceptId: sessionId, reason: 'closed_by_user' });
      if (count) await recordEvent(tx, user.id, 'session.others_closed', clientOf(req));
      return count;
    });
    res.json({ closed });
  });

  router.post('/password', throttle, validate({ body: passwordBody }), async (req, res) => {
    const { password: current, newPassword } = req.valid.body;
    if (current === newPassword) throw badRequest('La contraseña nueva debe ser distinta');
    // Antes de pedir el segundo factor, para no gastar un código si la contraseña nueva no sirve.
    await checkBreached(newPassword);
    const { user, client } = await reauthenticate(req);
    const passwordHash = await hashPassword(newPassword);
    const session = await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      await changePassword(tx, { userId: user.id, passwordHash, mail, client, type: 'password.changed' });
      return replaceSessions(tx, {
        userId: user.id, sessionId: req.auth.sessionId, amr: req.auth.amr, client, reason: 'password_changed',
      });
    });
    await sessionCookie.respond(res, session);
  });

  // Primer paso: entrega el secreto. No protege la cuenta hasta confirmar un código.
  router.post('/mfa/totp', throttle, validate({ body: reauthBody }), async (req, res) => {
    const { user } = await reauthenticate(req);
    const secret = randomBytes(20);
    const stored = await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      return tx.run(
        `INSERT INTO totp_credentials (user_id, secret) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret, last_used_step = 0
           WHERE totp_credentials.confirmed_at IS NULL`,
        [user.id, vault.encrypt(secret, totpContext(user.id))],
      );
    });
    if (!stored) throw conflict('La verificación en dos pasos ya está activa', 'mfa_already_enabled');
    res.json({
      secret: base32(secret),
      uri: otpauthUri({ secret, account: user.email, issuer: config.appName }),
    });
  });

  router.post('/mfa/totp/confirm', throttle, validate({ body: confirmBody }), async (req, res) => {
    const { user, sessionId } = req.auth;
    const client = clientOf(req);
    const { session, recoveryCodes } = await db.transaction(async (tx) => {
      // Mismo orden de bloqueo que el cambio de contraseña: primero la cuenta.
      await tx.run('SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE', [user.id]);
      const pending = await tx.one(
        'SELECT secret FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NULL FOR UPDATE',
        [user.id],
      );
      if (!pending) throw conflict('No hay una activación pendiente', 'mfa_not_pending');
      const step = matchStep(vault.decrypt(pending.secret, totpContext(user.id)), req.valid.body.code);
      if (!step) throw badRequest('El código no es correcto. Revisa la hora de tu teléfono.');

      await tx.run('UPDATE totp_credentials SET confirmed_at = now(), last_used_step = $2 WHERE user_id = $1', [
        user.id, step,
      ]);
      // Las demás sesiones se abrieron solo con contraseña. Esta acaba de demostrar ambos factores.
      const session = await replaceSessions(tx, {
        userId: user.id, sessionId, amr: MFA_METHODS, client, reason: 'mfa_enabled',
      });
      await recordEvent(tx, user.id, 'mfa.enabled', client);
      await mail.enqueue(tx, user.email, 'mfaEnabled');
      return { session, recoveryCodes: await credentials.replaceRecoveryCodes(tx, user.id) };
    });
    await sessionCookie.respond(res, session, { recoveryCodes });
  });

  router.post('/mfa/disable', throttle, validate({ body: reauthBody }), async (req, res) => {
    const { user, client } = await reauthenticate(req);
    if (!user.mfaEnabled) throw conflict('La verificación en dos pasos no está activa', 'mfa_not_enabled');
    await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      await tx.run('DELETE FROM totp_credentials WHERE user_id = $1', [user.id]);
      await tx.run('DELETE FROM recovery_codes WHERE user_id = $1', [user.id]);
      await recordEvent(tx, user.id, 'mfa.disabled', client);
      await mail.enqueue(tx, user.email, 'mfaDisabled');
    });
    res.status(204).end();
  });

  router.post('/mfa/recovery-codes', throttle, validate({ body: reauthBody }), async (req, res) => {
    const { user, client } = await reauthenticate(req);
    if (!user.mfaEnabled) throw conflict('La verificación en dos pasos no está activa', 'mfa_not_enabled');
    const recoveryCodes = await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      await recordEvent(tx, user.id, 'mfa.recovery_codes_replaced', client);
      return credentials.replaceRecoveryCodes(tx, user.id);
    });
    res.json({ recoveryCodes });
  });

  return router;
}
