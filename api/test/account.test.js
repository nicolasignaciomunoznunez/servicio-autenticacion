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

  it('bloquea tras cinco fallos sin decirlo, y se libera al vencer el plazo', async () => {
    const user = await t.addUser();
    for (let i = 0; i < 5; i++) await post('/login', { email: user.email, password: 'incorrecta' }).expect(401);
    expect(await canLogin(user.email, PASSWORD)).toBe(false);
    await t.root.run("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1", [user.id]);
    expect(await canLogin(user.email, PASSWORD)).toBe(true);
  });

  it('insistir durante el bloqueo no lo extiende', async () => {
    const user = await t.addUser();
    const lockedUntil = async () =>
      (await t.root.one('SELECT locked_until AS until FROM users WHERE id = $1', [user.id])).until?.getTime();
    for (let i = 0; i < 5; i++) await post('/login', { email: user.email, password: 'incorrecta' });
    const before = await lockedUntil();
    expect(before).toBeGreaterThan(Date.now());
    for (let i = 0; i < 6; i++) await post('/login', { email: user.email, password: 'incorrecta' });
    expect(await lockedUntil()).toBe(before);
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

  it('se cambia con la actual, conserva esta sesión y cierra las demás', async () => {
    const user = await t.addUser();
    const other = await t.login(user);
    const agent = await t.login(user);
    const change = (body) => agent.post('/v1/me/password').send(body);
    await change({ password: 'incorrecta', newPassword: NEW_PASSWORD }).expect(400);
    await change({ password: PASSWORD, newPassword: PASSWORD }).expect(400);
    await change({ password: PASSWORD, newPassword: NEW_PASSWORD }).expect(204);
    await agent.get('/v1/me').expect(200);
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
