import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { CHROME, FIREFOX, refreshCookie, startApp } from './helpers.js';

let t;
beforeAll(async () => (t = await startApp()));
afterAll(() => t.stop());

/** Renueva con una cookie concreta, como haría quien la copió. */
const refresh = (cookie, userAgent = CHROME) =>
  t.client(userAgent).post('/v1/token/refresh').set('Cookie', cookie);
/** Envejece los tokens usados para salir del margen de solicitudes simultáneas. */
const skipRaceWindow = (userId) =>
  t.root.run(
    `UPDATE refresh_tokens SET used_at = used_at - interval '1 minute'
      WHERE session_id IN (SELECT id FROM sessions WHERE user_id = $1)`,
    [userId],
  );

describe('rotación', () => {
  it('entrega un token distinto en cada renovación, dentro de la misma sesión', async () => {
    const agent = await t.login(await t.addUser());
    const second = await refresh(agent.cookie).expect(200);
    const third = await refresh(refreshCookie(second)).expect(200);
    expect(new Set([agent.cookie, refreshCookie(second), refreshCookie(third)]).size).toBe(3);

    const { body } = await agent.get('/v1/me/sessions').expect(200);
    expect(body.sessions).toHaveLength(1);
    expect(body.sessions[0]).toMatchObject({ current: true, device: 'Chrome en Windows', amr: ['pwd'] });
  });

  it('protege la cookie y no entrega el token de refresco en el cuerpo', async () => {
    const user = await t.addUser();
    const res = await t.client().post('/v1/login').send({ email: user.email, password: 'una-clave-de-prueba' });
    expect(res.get('Set-Cookie')[0]).toMatch(/HttpOnly.*SameSite=Strict/);
    expect(Object.keys(res.body).sort()).toEqual(['accessToken', 'expiresIn', 'tokenType']);
  });

  it('en la base solo guarda el hash', async () => {
    const agent = await t.login(await t.addUser());
    const token = agent.cookie.split('=')[1];
    const rows = await t.root.many("SELECT encode(token_hash, 'escape') AS hash FROM refresh_tokens");
    expect(rows.some((r) => r.hash.includes(token))).toBe(false);
  });
});

describe('detección de robo', () => {
  it('si se usa primero la copia robada, cierra la sesión cuando vuelve la persona', async () => {
    const user = await t.addUser();
    const victim = await t.login(user);
    const thief = await refresh(victim.cookie, FIREFOX).expect(200);
    await skipRaceWindow(user.id);

    const res = await refresh(victim.cookie).expect(401);
    expect(refreshCookie(res)).toBe('refresh=');

    // El token que obtuvo el ladrón y los de acceso ya emitidos quedan inservibles.
    await refresh(refreshCookie(thief), FIREFOX).expect(401);
    await victim.get('/v1/me').expect(401);
    await t.client(FIREFOX).get('/v1/me').set('Authorization', `Bearer ${thief.body.accessToken}`).expect(401);

    expect(await t.events(user.id)).toContain('session.token_reused');
    expect((await t.emailsTo(user.email)).at(-1).subject).toBe('Cerramos una sesión por seguridad');
  });

  it('si la persona renovó primero, la copia tampoco sirve', async () => {
    const user = await t.addUser();
    const victim = await t.login(user);
    const renewed = await refresh(victim.cookie).expect(200);
    await skipRaceWindow(user.id);
    await refresh(victim.cookie, FIREFOX).expect(401);
    await refresh(refreshCookie(renewed)).expect(401);
  });

  it('no afecta las demás sesiones de la persona', async () => {
    const user = await t.addUser();
    const stolen = await t.login(user);
    const other = await t.login(user, FIREFOX);
    await refresh(stolen.cookie).expect(200);
    await skipRaceWindow(user.id);
    await refresh(stolen.cookie).expect(401);
    await other.get('/v1/me').expect(200);
    await refresh(other.cookie).expect(200);
  });

  it('con solicitudes simultáneas entrega un solo token y no lo confunde con un robo', async () => {
    const agent = await t.login(await t.addUser());
    const results = await Promise.all(Array.from({ length: 8 }, () => refresh(agent.cookie)));
    const winners = results.filter((r) => r.status === 200);
    const races = results.filter((r) => r.status === 409);
    expect([winners.length, races.length]).toEqual([1, 7]);
    expect(races.every((r) => r.body.error.code === 'refresh_race' && !r.get('Set-Cookie'))).toBe(true);
    await refresh(refreshCookie(winners[0])).expect(200);
  });
});

describe('vencimiento', () => {
  const expire = (table, column, userId) =>
    t.root.run(
      table === 'sessions'
        ? `UPDATE sessions SET ${column} = now() - interval '1 second' WHERE user_id = $1`
        : `UPDATE refresh_tokens SET ${column} = now() - interval '1 second'
            WHERE session_id IN (SELECT id FROM sessions WHERE user_id = $1)`,
      [userId],
    );

  it('por inactividad', async () => {
    const agent = await t.login(await t.addUser());
    await expire('refresh_tokens', 'expires_at', agent.user.id);
    await refresh(agent.cookie).expect(401);
  });

  it('por duración total, aunque se renueve siempre', async () => {
    const agent = await t.login(await t.addUser());
    await expire('sessions', 'expires_at', agent.user.id);
    await refresh(agent.cookie).expect(401);
    await agent.get('/v1/me').expect(401);
  });

  it('un token nunca dura más que su sesión', async () => {
    const agent = await t.login(await t.addUser());
    await t.root.run("UPDATE sessions SET expires_at = now() + interval '1 hour' WHERE user_id = $1", [agent.user.id]);
    await refresh(agent.cookie).expect(200);
    const { ok } = await t.root.one(
      `SELECT bool_and(t.expires_at <= s.expires_at) AS ok FROM refresh_tokens t JOIN sessions s ON s.id = t.session_id
        WHERE s.user_id = $1 AND t.used_at IS NULL`,
      [agent.user.id],
    );
    expect(ok).toBe(true);
  });
});

describe('administración de sesiones', () => {
  it('cierra una sesión propia al instante', async () => {
    const user = await t.addUser();
    const phone = await t.login(user, FIREFOX);
    const laptop = await t.login(user);
    const { body } = await laptop.get('/v1/me/sessions');
    const other = body.sessions.find((s) => !s.current);
    await laptop.delete(`/v1/me/sessions/${other.id}`).expect(204);
    await phone.get('/v1/me').expect(401);
    await refresh(phone.cookie).expect(401);
    await laptop.get('/v1/me').expect(200);
  });

  it('una sesión ajena responde como inexistente y sigue abierta', async () => {
    const victim = await t.login(await t.addUser());
    const attacker = await t.login(await t.addUser());
    const { body } = await victim.get('/v1/me/sessions');
    await attacker.delete(`/v1/me/sessions/${body.sessions[0].id}`).expect(404);
    await victim.get('/v1/me').expect(200);
  });

  it('cierra todas menos la actual', async () => {
    const user = await t.addUser();
    const others = [await t.login(user), await t.login(user)];
    const current = await t.login(user);
    const { body } = await current.post('/v1/me/sessions/close-others').expect(200);
    expect(body.closed).toBe(2);
    for (const other of others) await other.get('/v1/me').expect(401);
    await current.get('/v1/me').expect(200);
  });

  it('al salir revoca la sesión completa', async () => {
    const agent = await t.login(await t.addUser());
    await agent.post('/v1/logout').expect(204);
    await agent.get('/v1/me').expect(401);
    await refresh(agent.cookie).expect(401);
    await t.client().post('/v1/logout').expect(204);
  });

  it('avisa solo cuando el dispositivo es nuevo', async () => {
    const user = await t.addUser();
    await t.login(user);
    await t.login(user);
    expect(await t.emailsTo(user.email)).toHaveLength(0);
    await t.login(user, FIREFOX);
    const [message] = await t.emailsTo(user.email);
    expect(message.subject).toBe('Nuevo inicio de sesión');
    expect(message.text).toContain('Firefox en Linux');
  });
});
