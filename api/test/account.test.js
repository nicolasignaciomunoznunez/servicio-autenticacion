import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { badRequest } from '../src/lib/errors.js';
import { PASSWORD, startApp } from './helpers.js';

const LEAKED = 'contraseña-filtrada';
const NEW_PASSWORD = 'otra-clave-muy-distinta';

let t;
beforeAll(async () => {
  t = await startApp({}, {
    checkBreached: async (password) => {
      if (password === LEAKED) throw badRequest('Filtrada');
    },
  });
});
afterAll(() => t.stop());

const post = (path, body) => t.client().post(`/v1${path}`).send(body);
const canLogin = async (email, password) => (await post('/login', { email, password })).status === 200;

describe('registro', () => {
  it('crea la cuenta desde el enlace del correo', async () => {
    await post('/registration', { email: 'Nueva@Ejemplo.cl' }).expect(202);
    const token = await t.linkToken('nueva@ejemplo.cl');
    await post('/registration/complete', { token, password: PASSWORD }).expect(201);
    expect(await canLogin('NUEVA@ejemplo.cl', PASSWORD)).toBe(true);
    // El enlace sirve una sola vez.
    await post('/registration/complete', { token, password: PASSWORD }).expect(400);
  });

  it('responde lo mismo si el correo ya tiene cuenta, y avisa a su dueño', async () => {
    const user = await t.addUser();
    const existing = await post('/registration', { email: user.email }).expect(202);
    const fresh = await post('/registration', { email: 'desconocida@ejemplo.cl' }).expect(202);
    expect(existing.body).toEqual(fresh.body);
    expect((await t.emailsTo(user.email))[0].subject).toBe('Ya tienes una cuenta');
  });

  it('pedir otro enlace invalida el anterior', async () => {
    const email = 'dos-enlaces@ejemplo.cl';
    await post('/registration', { email });
    const first = await t.linkToken(email);
    await post('/registration', { email });
    const second = await t.linkToken(email);
    await post('/registration/complete', { token: first, password: PASSWORD }).expect(400);
    await post('/registration/complete', { token: second, password: PASSWORD }).expect(201);
  });

  it('un enlace usado dos veces a la vez crea una sola cuenta', async () => {
    const email = 'simultanea@ejemplo.cl';
    await post('/registration', { email });
    const token = await t.linkToken(email);
    const results = await Promise.all([1, 2, 3].map(() => post('/registration/complete', { token, password: PASSWORD })));
    expect(results.map((r) => r.status).sort()).toEqual([201, 400, 400]);
  });

  it('una contraseña rechazada no gasta el enlace', async () => {
    const email = 'reintento@ejemplo.cl';
    await post('/registration', { email });
    const token = await t.linkToken(email);
    for (const password of ['corta', 'aaaaaaaaaaaaaaaa', LEAKED]) {
      await post('/registration/complete', { token, password }).expect(400);
    }
    await post('/registration/complete', { token, password: PASSWORD }).expect(201);
  });
});

describe('inicio de sesión', () => {
  it('no distingue una cuenta inexistente de una contraseña incorrecta', async () => {
    const user = await t.addUser();
    const wrong = await post('/login', { email: user.email, password: 'incorrecta' }).expect(401);
    const missing = await post('/login', { email: 'nadie@ejemplo.cl', password: 'incorrecta' }).expect(401);
    expect(wrong.body).toEqual(missing.body);
  });

  const attempt = (email, password, ip = '203.0.113.1') =>
    post('/login', { email, password }).set('X-Forwarded-For', ip);
  const fail = async (email, times, ip) => {
    for (let i = 0; i < times; i++) await attempt(email, 'incorrecta', ip).expect(401);
  };
  const row = (email, ip) =>
    t.root.one(
      `SELECT failures, blocked_until AS "blockedUntil", extract(epoch FROM blocked_until - updated_at) / 60 AS minutes
         FROM auth_attempts WHERE account = sha256($1::bytea) AND ip = $2`,
      [Buffer.from(email), ip],
    );
  const expireBlocks = () => t.root.run("UPDATE auth_attempts SET blocked_until = now() - interval '1 second'");

  it('bloquea la dirección tras cinco fallos sin decirlo, y se libera al vencer el plazo', async () => {
    const { email } = await t.addUser();
    await fail(email, 5);
    await attempt(email, PASSWORD).expect(401);
    await expireBlocks();
    await attempt(email, PASSWORD).expect(200);
  });

  it('un tercero no deja fuera al dueño, que entra desde otra dirección', async () => {
    const { email } = await t.addUser();
    await fail(email, 8, '198.51.100.7');
    await attempt(email, PASSWORD, '203.0.113.1').expect(200);
    // Que el dueño entre no le regala más intentos al otro.
    await attempt(email, PASSWORD, '198.51.100.7').expect(401);
  });

  it('insistir durante el bloqueo no lo extiende, y fallar después lo duplica', async () => {
    const { email } = await t.addUser();
    await fail(email, 5);
    const before = await row(email, '203.0.113.1');
    expect(Number(before.minutes)).toBe(15);
    await fail(email, 3);
    expect(await row(email, '203.0.113.1')).toEqual(before);
    await expireBlocks();
    await fail(email, 1);
    expect(Number((await row(email, '203.0.113.1')).minutes)).toBe(30);
  });

  it('muchas direcciones a la vez también se detienen', async () => {
    const { email } = await t.addUser();
    for (let i = 1; i <= 5; i++) await fail(email, 4, `198.51.100.${i}`);
    await attempt(email, PASSWORD, '203.0.113.99').expect(401);
    expect(await row(email, '')).toMatchObject({ failures: 20 });
    await expireBlocks();
    await attempt(email, PASSWORD, '203.0.113.99').expect(200);
  });

  it('enviar los intentos juntos no permite más de cinco', async () => {
    const { email } = await t.addUser();
    const passwords = Array.from({ length: 40 }, () => 'incorrecta');
    await Promise.all(passwords.map((password) => attempt(email, password)));
    expect(await row(email, '203.0.113.1')).toMatchObject({ failures: 5 });
    expect(await row(email, '')).toMatchObject({ failures: 5 });
  });

  it('cuenta los intentos igual cuando la cuenta no existe', async () => {
    const email = 'inexistente@ejemplo.cl';
    await fail(email, 6);
    expect(await row(email, '203.0.113.1')).toMatchObject({ failures: 5 });
  });
});

describe('contraseña', () => {
  it('se recupera por correo y cierra todas las sesiones', async () => {
    const user = await t.addUser();
    const session = await t.login(user);
    await post('/password/forgot', { email: user.email }).expect(202);
    const token = await t.linkToken(user.email);
    await post('/password/reset', { token, password: NEW_PASSWORD }).expect(204);
    await session.get('/v1/me').expect(401);
    expect(await canLogin(user.email, PASSWORD)).toBe(false);
    expect(await canLogin(user.email, NEW_PASSWORD)).toBe(true);
    await post('/password/reset', { token, password: PASSWORD }).expect(400);
    expect((await t.emailsTo(user.email)).at(-1).subject).toBe('Tu contraseña cambió');
  });

  it('ningún ingreso con la contraseña antigua sobrevive a un cambio simultáneo', async () => {
    for (let round = 0; round < 4; round++) {
      const user = await t.addUser();
      await post('/password/forgot', { email: user.email });
      const token = await t.linkToken(user.email);
      const reset = post('/password/reset', { token, password: NEW_PASSWORD }).then((r) => r.status);
      const logins = Array.from({ length: 25 }, async (_, i) => {
        await new Promise((resolve) => setTimeout(resolve, i * 4));
        // Cada uno desde su dirección, para que el límite de intentos no oculte la carrera.
        await post('/login', { email: user.email, password: PASSWORD }).set('X-Forwarded-For', `198.51.100.${i}`);
      });
      expect(await reset).toBe(204);
      await Promise.all(logins);
      const { alive } = await t.root.one(
        'SELECT count(*)::int AS alive FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
        [user.id],
      );
      expect(alive).toBe(0);
    }
  });

  it('pedir la recuperación no revela si la cuenta existe', async () => {
    const user = await t.addUser();
    const known = await post('/password/forgot', { email: user.email }).expect(202);
    const unknown = await post('/password/forgot', { email: 'ninguna@ejemplo.cl' }).expect(202);
    expect(known.body).toEqual(unknown.body);
  });

  it('un enlace vencido o de otro tipo no sirve', async () => {
    const user = await t.addUser();
    await post('/password/forgot', { email: user.email });
    const token = await t.linkToken(user.email);
    await post('/registration/complete', { token, password: NEW_PASSWORD }).expect(400);
    await t.root.run("UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE user_id = $1", [user.id]);
    await post('/password/reset', { token, password: NEW_PASSWORD }).expect(400);
  });

  it('se cambia con la actual, renueva esta sesión y cierra las demás', async () => {
    const user = await t.addUser();
    const other = await t.login(user);
    const agent = await t.login(user);
    const change = (body) => agent.post('/v1/me/password').send(body);
    await change({ password: 'incorrecta', newPassword: NEW_PASSWORD }).expect(400);
    await change({ password: PASSWORD, newPassword: PASSWORD }).expect(400);
    const res = await change({ password: PASSWORD, newPassword: NEW_PASSWORD }).expect(200);
    const renewed = () => t.client().get('/v1/me').set('Authorization', `Bearer ${res.body.accessToken}`);
    await renewed().expect(200);
    // Una copia de los tokens anteriores de esta misma sesión tampoco sirve, y no afecta a la nueva.
    await agent.get('/v1/me').expect(401);
    await t.client().post('/v1/token/refresh').set('Cookie', agent.cookie).expect(401);
    await renewed().expect(200);
    await agent.post('/v1/token/refresh').expect(200);
    await other.get('/v1/me').expect(401);
  });
});

describe('historial', () => {
  it('muestra solo los movimientos propios, por páginas', async () => {
    await t.login(await t.addUser());
    const user = await t.addUser();
    await post('/login', { email: user.email, password: 'incorrecta' });
    const agent = await t.login(user);
    const first = await agent.get('/v1/me/events?limit=1').expect(200);
    expect(first.body.events.map((e) => e.type)).toEqual(['login.succeeded']);
    const second = await agent.get(`/v1/me/events?limit=5&before=${first.body.next}`).expect(200);
    expect(second.body.events.map((e) => e.type)).toEqual(['login.failed']);
    expect(second.body.next).toBeNull();
  });
});
