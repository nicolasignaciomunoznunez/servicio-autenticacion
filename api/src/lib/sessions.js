import { unauthorized } from './errors.js';
import { recordEvent } from './events.js';
import { hashToken, newToken } from './vault.js';

export const SESSION_DAYS = 30;
const IDLE_DAYS = 7;
// Dos pestañas pueden renovar a la vez con la misma cookie. Pasado este margen se considera robo.
const RACE_SECONDS = 10;

const addToken = async (tx, sessionId) => {
  const token = newToken();
  await tx.run(
    `INSERT INTO refresh_tokens (token_hash, session_id, expires_at)
     SELECT $1, id, LEAST(expires_at, now() + interval '${IDLE_DAYS} days') FROM sessions WHERE id = $2`,
    [hashToken(token), sessionId],
  );
  return token;
};

export async function createSession(tx, { userId, amr, client }) {
  const { known } = await tx.one(
    `SELECT NOT EXISTS (SELECT 1 FROM sessions WHERE user_id = $1)
            OR EXISTS (SELECT 1 FROM sessions WHERE user_id = $1 AND device = $2) AS known`,
    [userId, client.device],
  );
  const session = await tx.one(
    `INSERT INTO sessions (user_id, amr, device, ip, expires_at)
     VALUES ($1, $2, $3, $4, now() + interval '${SESSION_DAYS} days')
     RETURNING id, created_at AS "createdAt"`,
    [userId, amr, client.device, client.ip],
  );
  return {
    sessionId: session.id,
    userId,
    amr,
    authTime: session.createdAt,
    newDevice: !known,
    refreshToken: await addToken(tx, session.id),
  };
}

/**
 * Cierra todas las sesiones y abre una nueva para quien hizo el cambio. Conservar la actual dejaría
 * viva una copia robada de sus tokens.
 */
export async function replaceSessions(tx, { userId, sessionId, amr, client, reason }) {
  // Otra solicitud pudo cerrarla después de que se aceptó su token de acceso.
  if (!(await revokeSessions(tx, { userId, sessionId, reason }))) throw unauthorized('Tu sesión se cerró');
  await revokeSessions(tx, { userId, reason });
  return createSession(tx, { userId, amr, client });
}

/**
 * Cambia un token de refresco por el siguiente. Un token ya usado significa que existen dos copias,
 * y como no se sabe cuál es la legítima, se cierra la sesión para ambas.
 *
 * Devuelve `status`: ok, race (otra pestaña acaba de renovar), reused o invalid.
 */
export async function rotateRefreshToken(tx, token, client) {
  // Se bloquean ambas filas: una segunda solicitud con el mismo token espera y luego lo ve usado.
  const row = await tx.one(
    `SELECT s.id AS "sessionId", s.user_id AS "userId", s.amr, s.created_at AS "authTime",
            t.used_at IS NOT NULL AS used,
            COALESCE(t.used_at > clock_timestamp() - interval '${RACE_SECONDS} seconds', false) AS recent,
            s.revoked_at IS NULL AND s.expires_at > now() AS alive,
            t.expires_at > now() AS fresh
       FROM refresh_tokens t JOIN sessions s ON s.id = t.session_id
      WHERE t.token_hash = $1
        FOR UPDATE`,
    [hashToken(token)],
  );
  if (!row?.alive) return { status: 'invalid' };

  if (row.used) {
    // Dentro del margen no se entrega ningún token: la pestaña reintenta con la cookie ya renovada.
    if (row.recent) return { status: 'race' };
    await revokeSessions(tx, { userId: row.userId, sessionId: row.sessionId, reason: 'token_reused' });
    await recordEvent(tx, row.userId, 'session.token_reused', client);
    return { status: 'reused', userId: row.userId };
  }
  if (!row.fresh) return { status: 'invalid' };

  await tx.run('UPDATE refresh_tokens SET used_at = clock_timestamp() WHERE token_hash = $1', [hashToken(token)]);
  await tx.run('UPDATE sessions SET last_used_at = now(), ip = $2 WHERE id = $1', [row.sessionId, client.ip]);
  return { status: 'ok', ...row, refreshToken: await addToken(tx, row.sessionId) };
}

/** Cierra una sesión, todas, o todas menos una. Devuelve cuántas cerró. */
export const revokeSessions = (tx, { userId, sessionId = null, exceptId = null, reason }) =>
  tx.run(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = $4
      WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
        AND ($2::uuid IS NULL OR id = $2) AND ($3::uuid IS NULL OR id <> $3)`,
    [userId, sessionId, exceptId, reason],
  );

/** Cierra la sesión a la que pertenece un token de refresco. */
export const revokeByRefreshToken = (tx, token) =>
  tx.one(
    `UPDATE sessions s SET revoked_at = now(), revoked_reason = 'logout'
       FROM refresh_tokens t
      WHERE t.token_hash = $1 AND s.id = t.session_id AND s.revoked_at IS NULL
      RETURNING s.user_id AS "userId"`,
    [hashToken(token)],
  );
