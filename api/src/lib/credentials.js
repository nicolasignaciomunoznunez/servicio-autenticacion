import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { createAttempts } from './attempts.js';
import { unauthorized } from './errors.js';
import { recordEvent } from './events.js';
import { verifyPassword } from './passwords.js';
import { base32, matchStep } from './totp.js';

const RECOVERY_CODES = 10;

export const totpContext = (userId) => `totp_credentials:${userId}`;

export const secondFactorSchema = z
  .string()
  .regex(/^(\d{6}|[A-Za-z2-7]{5}-?[A-Za-z2-7]{5})$/, 'Escribe los 6 dígitos o un código de recuperación');

const USER = `
  SELECT u.id, u.email, u.password_hash AS "passwordHash",
         EXISTS (SELECT 1 FROM totp_credentials t
                  WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS "mfaEnabled"
    FROM users u`;

export function createCredentials({ db, vault, logger }) {
  const attempts = createAttempts(db);

  async function useTotp(tx, userId, code) {
    const row = await tx.one(
      'SELECT secret FROM totp_credentials WHERE user_id = $1 AND confirmed_at IS NOT NULL',
      [userId],
    );
    const step = row && matchStep(vault.decrypt(row.secret, totpContext(userId)), code);
    if (!step) return false;
    // La condición sobre el intervalo impide reutilizar un código, incluso en solicitudes simultáneas.
    return (
      (await tx.run('UPDATE totp_credentials SET last_used_step = $2 WHERE user_id = $1 AND last_used_step < $2', [
        userId, step,
      ])) === 1
    );
  }

  const useRecoveryCode = async (tx, userId, code) =>
    (await tx.run(
      'UPDATE recovery_codes SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL',
      [userId, vault.mac(code.toUpperCase().replaceAll('-', ''))],
    )) === 1;

  const byId = (userId) => db.one(`${USER} WHERE u.id = $1`, [userId]);

  /** Comprueba y gasta el segundo factor. Devuelve el método usado, o null. */
  async function checkSecondFactor(user, code, client) {
    const method = /^\d{6}$/.test(code) ? 'totp' : 'recovery_code';
    const use = method === 'totp' ? useTotp : useRecoveryCode;
    // Con la cuenta bloqueada no se prueba el código, así tampoco se gasta.
    if ((await attempts.reserve(user.email, client)) && (await use(db, user.id, code))) return method;
    await recordEvent(db, user.id, 'mfa.failed', client);
    return null;
  }

  return {
    byId,
    checkSecondFactor,

    /** Devuelve la persona si la contraseña es correcta y no hay un bloqueo; si no, null. */
    async checkPassword(email, password, client) {
      const user = await db.one(`${USER} WHERE u.email = $1`, [email]);
      const allowed = await attempts.reserve(email, client);
      // Se verifica siempre, también sin cuenta o con bloqueo, para no revelar cuál es el caso.
      const matches = await verifyPassword(user?.passwordHash, password);
      if (matches && allowed) {
        await attempts.giveBack(email, client);
        return user;
      }
      // Sin esperar: si demorara la respuesta, el tiempo delataría que la cuenta existe.
      if (user) {
        recordEvent(db, user.id, 'login.failed', client).catch((error) =>
          logger.error({ err: error }, 'no se pudo registrar un intento fallido'),
        );
      }
      return null;
    },

    clearFailures: attempts.clear,

    /**
     * Bloquea la cuenta y confirma que la contraseña sigue siendo la que se comprobó. Va al comienzo
     * de cada transacción que depende de ella: un cambio simultáneo termina antes, y aquí se rechaza,
     * o espera, y después cierra lo que se haya abierto.
     */
    async confirmUnchanged(tx, user) {
      const row = await tx.one(
        'SELECT password_hash AS "passwordHash" FROM users WHERE id = $1 FOR NO KEY UPDATE',
        [user.id],
      );
      if (row.passwordHash !== user.passwordHash) throw unauthorized('Tu contraseña cambió. Vuelve a iniciar sesión.');
    },

    /** Reemplaza los códigos de recuperación. Es la única vez que se ven en claro. */
    async replaceRecoveryCodes(tx, userId) {
      const codes = Array.from({ length: RECOVERY_CODES }, () => base32(randomBytes(7)).slice(0, 10));
      await tx.run('DELETE FROM recovery_codes WHERE user_id = $1', [userId]);
      await tx.run('INSERT INTO recovery_codes (user_id, code_hash) SELECT $1, unnest($2::bytea[])', [
        userId, codes.map(vault.mac),
      ]);
      return codes.map((code) => `${code.slice(0, 5)}-${code.slice(5)}`);
    },
  };
}
