import { Router } from 'express';
import { z } from 'zod';
import { clientOf } from '../lib/device.js';
import { badRequest, conflict, notFound } from '../lib/errors.js';
import { recordEvent } from '../lib/events.js';
import { registrationResponseSchema } from '../lib/passkeys.js';
import { reauthBody } from '../middleware/auth.js';
import { validate } from '../middleware/validate.js';

const MAX_PASSKEYS = 20;

const createBody = z.strictObject({
  name: z.string().trim().min(1, 'Ponle un nombre').max(60),
  response: registrationResponseSchema,
});
const passkeyParams = z.object({ id: z.string().regex(/^[\w-]{1,1366}$/) });

/** Passkeys de la propia cuenta. Agregar o quitar una pide de nuevo las credenciales. */
export function passkeysRouter({ db, credentials, mail, passkeys, reauthenticate, throttleReauth }) {
  const router = Router();

  router.get('/', async (req, res) => {
    const list = await db.many(
      `SELECT id, name, synced, created_at AS "createdAt", last_used_at AS "lastUsedAt"
         FROM passkeys WHERE user_id = $1 ORDER BY created_at`,
      [req.auth.user.id],
    );
    res.json({ passkeys: list });
  });

  // El desafío que entrega queda atado a la persona, y es la prueba de que confirmó sus credenciales.
  router.post('/options', throttleReauth, validate({ body: reauthBody }), async (req, res) => {
    const { user } = await reauthenticate(req);
    const { total } = await db.one('SELECT count(*)::int AS total FROM passkeys WHERE user_id = $1', [user.id]);
    if (total >= MAX_PASSKEYS) throw conflict('Llegaste al máximo de passkeys. Elimina una que no uses.');
    const options = await db.transaction(async (tx) => {
      await credentials.confirmUnchanged(tx, user);
      return passkeys.registrationOptions(tx, user);
    });
    res.json(options);
  });

  router.post('/', throttleReauth, validate({ body: createBody }), async (req, res) => {
    const { user } = req.auth;
    const { name, response } = req.valid.body;
    const created = await passkeys.verifyRegistration(user.id, response);
    if (!created) throw badRequest('No se pudo comprobar la passkey. Vuelve a intentarlo.');
    await db.transaction(async (tx) => {
      const stored = await tx.run(
        `INSERT INTO passkeys (id, user_id, name, public_key, counter, transports, synced)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING`,
        [created.id, user.id, name, created.publicKey, created.counter, created.transports, created.synced],
      );
      if (!stored) throw conflict('Esa passkey ya está registrada');
      await recordEvent(tx, user.id, 'passkey.added', clientOf(req));
      await mail.enqueue(tx, user.email, 'passkeyAdded', { name });
    });
    res.status(201).json({ passkey: { id: created.id, name, synced: created.synced } });
  });

  router.post(
    '/:id/remove',
    throttleReauth,
    validate({ params: passkeyParams, body: reauthBody }),
    async (req, res) => {
      const { user, client } = await reauthenticate(req);
      await db.transaction(async (tx) => {
        await credentials.confirmUnchanged(tx, user);
        // Filtra también por dueño: una passkey ajena responde igual que una inexistente.
        const removed = await tx.one('DELETE FROM passkeys WHERE id = $1 AND user_id = $2 RETURNING name', [
          req.valid.params.id, user.id,
        ]);
        if (!removed) throw notFound('Esa passkey no existe');
        await recordEvent(tx, user.id, 'passkey.removed', client);
        await mail.enqueue(tx, user.email, 'passkeyRemoved', removed);
      });
      res.status(204).end();
    },
  );

  return router;
}
