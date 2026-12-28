import { hashToken, newToken } from './vault.js';

const MINUTES = { registration: 60, password_reset: 20, mfa: 5, passkey_registration: 5, passkey_login: 5 };
const MAX_ATTEMPTS = 5;

export const oneTimeTokenPattern = /^[\w-]{43}$/;

/** Emite un token de un solo uso. Pedir un enlace nuevo invalida el anterior. */
export async function issueOneTimeToken(tx, purpose, { userId = null, email = null }) {
  const token = newToken();
  // Un desafío de MFA no invalida otro: la persona puede estar entrando desde dos dispositivos.
  if (purpose !== 'mfa') {
    await tx.run('DELETE FROM one_time_tokens WHERE purpose = $1 AND (user_id = $2 OR email = $3)', [
      purpose, userId, email,
    ]);
  }
  await tx.run(
    `INSERT INTO one_time_tokens (token_hash, purpose, user_id, email, expires_at)
     VALUES ($1, $2, $3, $4, now() + interval '${MINUTES[purpose]} minutes')`,
    [hashToken(token), purpose, userId, email],
  );
  return token;
}

/** Lo borra en la misma operación que lo lee: de dos solicitudes simultáneas gana una sola. */
export const consumeOneTimeToken = (tx, purpose, token) =>
  tx.one(
    `DELETE FROM one_time_tokens WHERE token_hash = $1 AND purpose = $2 AND expires_at > now()
     RETURNING user_id AS "userId", email`,
    [hashToken(token), purpose],
  );

/** Cuenta el intento antes de comprobar el código, para que no sirva probar varios en paralelo. */
export const attemptChallenge = (db, token) =>
  db.one(
    `UPDATE one_time_tokens SET attempts = attempts + 1
      WHERE token_hash = $1 AND purpose = 'mfa' AND expires_at > now() AND attempts < ${MAX_ATTEMPTS}
      RETURNING user_id AS "userId"`,
    [hashToken(token)],
  );
