import { randomBytes } from 'node:crypto';
import { recordEvent } from './events.js';
import { verifyPassword } from './passwords.js';
import { base32, matchStep } from './totp.js';

const MAX_FAILURES = 5;
const LOCK_MINUTES = 15;
const RECOVERY_CODES = 10;

export const totpContext = (userId) => `totp_credentials:${userId}`;

const USER = `
  SELECT u.id, u.email, u.password_hash AS "passwordHash",
         COALESCE(u.locked_until > now(), false) AS locked,
         EXISTS (SELECT 1 FROM totp_credentials t
                  WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) AS "mfaEnabled"
    FROM users u`;

export function createCredentials({ db, vault }) {
  async function registerFailure(user, type, client) {
    await db.transaction(async (tx) => {
      // Estando bloqueada no se suma: si no, un atacante podría extender el bloqueo sin fin.
      if (!user.locked) {
        await tx.run(
          `UPDATE users
              SET failed_logins = CASE WHEN failed_logins + 1 >= ${MAX_FAILURES} THEN 0 ELSE failed_logins + 1 END,
                  locked_until = CASE WHEN failed_logins + 1 >= ${MAX_FAILURES}
                                      THEN now() + interval '${LOCK_MINUTES} minutes' ELSE locked_until END
            WHERE id = $1`,
          [user.id],
        );
      }
      await recordEvent(tx, user.id, type, client);
    });
  }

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
    const valid =
      !user.locked && (method === 'totp' ? await useTotp(db, user.id, code) : await useRecoveryCode(db, user.id, code));
    if (valid) return method;
    await registerFailure(user, 'mfa.failed', client);
    return null;
  }

  return {
    byId,
    checkSecondFactor,

    /** Devuelve la persona si la contraseña es correcta y la cuenta no está bloqueada; si no, null. */
    async checkPassword(where, password, client) {
      const user = where.email ? await db.one(`${USER} WHERE u.email = $1`, [where.email]) : await byId(where.id);
      // Se verifica siempre, también sin cuenta o bloqueada, para no revelar cuál es el caso.
      const matches = await verifyPassword(user?.passwordHash, password);
      if (matches && !user.locked) return user;
      if (user) await registerFailure(user, 'login.failed', client);
      return null;
    },

    resetFailures: (tx, userId) =>
      tx.run('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1', [userId]),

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
