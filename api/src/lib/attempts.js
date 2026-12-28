import { ipKeyGenerator } from 'express-rate-limit';
import { hashToken } from './vault.js';

/**
 * Dos límites, porque cada uno solo tiene un problema. Por dirección, quien falla se bloquea a sí
 * mismo y no al dueño. Por cuenta, quien reparte los intentos entre muchas direcciones también para.
 *
 * Al llegar al límite cada fallo duplica la espera. Con estos valores, una sola dirección no alcanza
 * en un día los fallos que bloquean la cuenta completa.
 */
const PER_IP = { limit: 5, baseMinutes: 15, maxMinutes: 12 * 60, expiresFrom: 'updated_at' };
const PER_ACCOUNT = { limit: 20, baseMinutes: 1, maxMinutes: 15, expiresFrom: 'started_at' };
const ALL = '';

/** Suma el intento si no hay un bloqueo vigente. Es una sola operación: no se puede ganar la carrera. */
const countOne = async (tx, account, ip, { limit, baseMinutes, maxMinutes, expiresFrom }) => {
  const expired = `a.${expiresFrom} < now() - interval '1 day'`;
  const row = await tx.one(
    `INSERT INTO auth_attempts AS a (account, ip, failures) VALUES ($1, $2, 1)
     ON CONFLICT (account, ip) DO UPDATE SET
       failures = CASE WHEN ${expired} THEN 1 ELSE a.failures + 1 END,
       started_at = CASE WHEN ${expired} THEN now() ELSE a.started_at END,
       updated_at = now(),
       blocked_until = CASE WHEN ${expired} OR a.failures + 1 < ${limit} THEN NULL
         ELSE now() + interval '1 minute'
              * LEAST(${maxMinutes}, ${baseMinutes} * 2 ^ LEAST(a.failures + 1 - ${limit}, 20)) END
     WHERE a.blocked_until IS NULL OR a.blocked_until <= now()
     RETURNING failures`,
    [account, ip],
  );
  return Boolean(row);
};

const giveBackOne = (tx, account, ip) =>
  tx.run(
    `UPDATE auth_attempts SET failures = GREATEST(failures - 1, 0), blocked_until = NULL
      WHERE account = $1 AND ip = $2`,
    [account, ip],
  );

// Siempre primero la fila de la dirección y luego la de la cuenta, para que no haya interbloqueos.
export function createAttempts(db) {
  const keys = (email, client) => [hashToken(email), ipKeyGenerator(client.ip)];

  return {
    /** Se llama antes de comprobar, y cuenta como fallo hasta que se devuelva. False: está bloqueado. */
    reserve(email, client) {
      const [account, ip] = keys(email, client);
      return db.transaction(async (tx) => {
        if (!(await countOne(tx, account, ip, PER_IP))) return false;
        if (await countOne(tx, account, ALL, PER_ACCOUNT)) return true;
        await giveBackOne(tx, account, ip);
        return false;
      });
    },

    /** El intento era correcto. Los fallos anteriores siguen contando. */
    giveBack(email, client) {
      const [account, ip] = keys(email, client);
      return db.transaction(async (tx) => {
        await giveBackOne(tx, account, ip);
        await giveBackOne(tx, account, ALL);
      });
    },

    /** La persona demostró todos sus factores. No perdona los fallos hechos desde otras direcciones. */
    async clear(tx, email, client) {
      const [account, ip] = keys(email, client);
      await tx.run('DELETE FROM auth_attempts WHERE account = $1 AND ip = $2', [account, ip]);
      await tx.run('DELETE FROM auth_attempts WHERE account = $1 AND ip = $2', [account, ALL]);
    },
  };
}
