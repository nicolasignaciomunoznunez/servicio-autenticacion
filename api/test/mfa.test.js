import { decodeJwt } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PASSWORD, startApp, totp } from './helpers.js';

let t;
beforeAll(async () => (t = await startApp()));
afterAll(() => t.stop());

const answer = (challenge, code) => t.client().post('/v1/login/mfa').send({ challenge, code });
/** Un código que con seguridad no corresponde a ninguno de los intervalos aceptados. */
const wrongCode = (secret) => {
  const valid = [-1, 0, 1, 2].map((offset) => totp(secret, offset));
  return ['000000', '111111', '222222', '333333', '444444'].find((c) => !valid.includes(c));
};
const setup = async () => {
  const user = await t.addUser();
  const agent = await t.login(user);
  return { user, agent, ...(await t.enableMfa(agent)) };
};

describe('activación', () => {
  it('no protege la cuenta hasta confirmar un código', async () => {
    const user = await t.addUser();
    const agent = await t.login(user);
    const { body } = await agent.post('/v1/me/mfa/totp').send({ password: PASSWORD }).expect(200);
    expect(body.uri).toMatch(/^otpauth:\/\/totp\/.+\?secret=[A-Z2-7]{32}&issuer=/);
    expect((await t.login(user)).token).toBeTruthy();
    await agent.post('/v1/me/mfa/totp/confirm').send({ code: wrongCode(body.secret) }).expect(400);
    await agent.post('/v1/me/mfa/totp/confirm').send({ code: totp(body.secret) }).expect(200);
    expect((await t.login(user)).challenge).toBeTruthy();
  });

  it('exige la contraseña y cierra las sesiones abiertas sin segundo factor', async () => {
    const user = await t.addUser();
    const other = await t.login(user);
    const agent = await t.login(user);
    await agent.post('/v1/me/mfa/totp').send({ password: 'incorrecta' }).expect(400);
    const stolen = agent.cookie;
    const { recoveryCodes } = await t.enableMfa(agent);
    expect(new Set(recoveryCodes).size).toBe(10);
    await other.get('/v1/me').expect(401);
    // La sesión que activó el segundo factor también cambia de tokens: una copia no lo hereda.
    await t.client().post('/v1/token/refresh').set('Cookie', stolen).expect(401);
    const { body } = await agent.get('/v1/me').expect(200);
    expect(body.user).toMatchObject({ mfaEnabled: true, recoveryCodesLeft: 10 });
    expect(body.session.amr).toContain('mfa');
  });

  it('no permite reemplazar un segundo factor activo', async () => {
    const { agent, secret } = await setup();
    await agent.post('/v1/me/mfa/totp').send({ password: PASSWORD, code: totp(secret, 1) }).expect(409);
  });

  it('guarda el secreto cifrado y los códigos como hash', async () => {
    const { user, recoveryCodes } = await setup();
    const row = await t.root.one('SELECT secret FROM totp_credentials WHERE user_id = $1', [user.id]);
    expect(row.secret.length).toBe(12 + 16 + 20);
    const { dump } = await t.root.one(
      "SELECT string_agg(encode(code_hash, 'escape'), '') AS dump FROM recovery_codes WHERE user_id = $1",
      [user.id],
    );
    expect(dump).not.toContain(recoveryCodes[0].replace('-', ''));
  });
});

describe('inicio de sesión', () => {
  it('pide el código y lo refleja en el token', async () => {
    const { user, secret } = await setup();
    const { challenge, token, cookie } = await t.login(user);
    expect(token).toBeUndefined();
    expect(cookie).toBeUndefined();
    const res = await answer(challenge, totp(secret, 1)).expect(200);
    expect(decodeJwt(res.body.accessToken).amr).toEqual(['pwd', 'otp', 'mfa']);
    // El desafío sirve una sola vez.
    await answer(challenge, totp(secret, 1)).expect(401);
  });

  it('un código interceptado no se puede reutilizar', async () => {
    const { user, secret } = await setup();
    const code = totp(secret, 1);
    await answer((await t.login(user)).challenge, code).expect(200);
    await answer((await t.login(user)).challenge, code).expect(401);
  });

  it('el mismo código en dos solicitudes simultáneas entra una vez', async () => {
    const { user, secret } = await setup();
    const challenges = [(await t.login(user)).challenge, (await t.login(user)).challenge];
    const code = totp(secret, 1);
    const results = await Promise.all(challenges.map((c) => answer(c, code)));
    expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
  });

  it('acepta un código de recuperación una vez, con o sin guion', async () => {
    const { user, recoveryCodes } = await setup();
    const [first, second] = recoveryCodes;
    await answer((await t.login(user)).challenge, first.toLowerCase()).expect(200);
    await answer((await t.login(user)).challenge, first).expect(401);
    await answer((await t.login(user)).challenge, second.replace('-', '')).expect(200);
    expect(await t.events(user.id)).toContain('mfa.recovery_code_used');
  });
});

describe('fuerza bruta', () => {
  it('un desafío admite cinco intentos, aunque lleguen juntos', async () => {
    const { user, secret } = await setup();
    const { challenge } = await t.login(user);
    const code = wrongCode(secret);
    await Promise.all(Array.from({ length: 12 }, () => answer(challenge, code).expect(401)));
    const { tried } = await t.root.one(
      "SELECT count(*)::int AS tried FROM security_events WHERE user_id = $1 AND type = 'mfa.failed'",
      [user.id],
    );
    expect(tried).toBe(5);
  });

  it('repartir los códigos entre muchos desafíos simultáneos tampoco da más intentos', async () => {
    const { user, secret } = await setup();
    const challenges = [];
    for (let i = 0; i < 12; i++) challenges.push((await t.login(user)).challenge);
    // El último código es el correcto: con el bloqueo activo se rechaza y no se gasta.
    await Promise.all(challenges.slice(0, 11).map((c) => answer(c, wrongCode(secret)).expect(401)));
    await answer(challenges.at(-1), totp(secret, 1)).expect(401);
    const { failures } = await t.root.one(
      "SELECT failures FROM auth_attempts WHERE account = sha256($1::bytea) AND ip = ''",
      [Buffer.from(user.email)],
    );
    expect(failures).toBe(5);
  });

  it('pedir desafíos nuevos no da más intentos: la cuenta se bloquea', async () => {
    const { user, secret } = await setup();
    const code = wrongCode(secret);
    const spare = (await t.login(user)).challenge;
    for (let i = 0; i < 5; i++) await answer((await t.login(user)).challenge, code).expect(401);
    await t.client().post('/v1/login').send({ email: user.email, password: PASSWORD }).expect(401);
    // Tampoco con un código correcto y un desafío obtenido antes del bloqueo.
    await answer(spare, totp(secret, 1)).expect(401);
  });
});

describe('cambios delicados', () => {
  it('un token de acceso no basta para desactivarlo', async () => {
    const { agent, secret, user } = await setup();
    const disable = (body) => agent.post('/v1/me/mfa/disable').send(body);
    await disable({}).expect(400);
    await disable({ password: PASSWORD }).expect(400);
    await disable({ password: PASSWORD, code: wrongCode(secret) }).expect(400);
    await disable({ password: PASSWORD, code: totp(secret, 1) }).expect(204);
    expect((await t.login(user)).token).toBeTruthy();
    expect((await t.emailsTo(user.email)).at(-1).subject).toBe('Se desactivó la verificación en dos pasos');
  });

  it('regenerar los códigos anula los anteriores', async () => {
    const { agent, secret, user, recoveryCodes } = await setup();
    const { body } = await agent
      .post('/v1/me/mfa/recovery-codes')
      .send({ password: PASSWORD, code: totp(secret, 1) })
      .expect(200);
    await answer((await t.login(user)).challenge, recoveryCodes[0]).expect(401);
    await answer((await t.login(user)).challenge, body.recoveryCodes[0]).expect(200);
  });

  it('recuperar la contraseña no salta el segundo factor y anula los desafíos pendientes', async () => {
    const { user, secret } = await setup();
    const { challenge } = await t.login(user);
    await t.client().post('/v1/password/forgot').send({ email: user.email });
    const password = 'otra-clave-muy-distinta';
    await t.client().post('/v1/password/reset').send({ token: await t.linkToken(user.email), password }).expect(204);
    await answer(challenge, totp(secret, 1)).expect(401);
    const res = await t.client().post('/v1/login').send({ email: user.email, password }).expect(200);
    expect(res.body.mfaRequired).toBe(true);
  });
});
