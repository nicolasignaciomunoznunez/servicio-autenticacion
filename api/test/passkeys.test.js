import { generateKeyPairSync } from 'node:crypto';
import { decodeJwt } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createAuthenticator } from './authenticator.js';
import { PASSWORD, startApp, totp } from './helpers.js';

let t;
beforeAll(async () => (t = await startApp()));
afterAll(() => t.stop());

const optionsFor = async (agent, body = { password: PASSWORD }) =>
  (await agent.post('/v1/me/passkeys/options').send(body).expect(200)).body;
const save = (agent, response, name = 'Mi teléfono') => agent.post('/v1/me/passkeys').send({ name, response });
const loginOptions = async () => (await t.client().post('/v1/login/passkey/options').expect(200)).body;
const loginWith = (response) => t.client().post('/v1/login/passkey').send({ response });

const setup = async () => {
  const user = await t.addUser();
  const agent = await t.login(user);
  const device = createAuthenticator();
  await save(agent, device.register(await optionsFor(agent))).expect(201);
  return { user, agent, device };
};

describe('registro', () => {
  it('agrega la passkey, la muestra y avisa por correo', async () => {
    const { user, agent, device } = await setup();
    const { body } = await agent.get('/v1/me/passkeys').expect(200);
    expect(body.passkeys).toMatchObject([{ id: device.id, name: 'Mi teléfono', lastUsedAt: null }]);
    expect(body.passkeys[0]).not.toHaveProperty('publicKey');
    expect(await t.events(user.id)).toContain('passkey.added');
    expect((await t.emailsTo(user.email)).at(-1).subject).toBe('Agregaste una passkey');
  });

  it('pide la contraseña, y el código si hay segundo factor', async () => {
    const agent = await t.login(await t.addUser());
    await agent.post('/v1/me/passkeys/options').send({ password: 'incorrecta' }).expect(400);
    const { secret } = await t.enableMfa(agent);
    await agent.post('/v1/me/passkeys/options').send({ password: PASSWORD }).expect(400);
    await optionsFor(agent, { password: PASSWORD, code: totp(secret, 1) });
  });

  it('no acepta un desafío de otra persona, repetido o inventado', async () => {
    const victim = await t.login(await t.addUser());
    const attacker = await t.login(await t.addUser());
    await save(victim, createAuthenticator().register(await optionsFor(attacker))).expect(400);

    const options = await optionsFor(victim);
    await save(victim, createAuthenticator().register(options)).expect(201);
    await save(victim, createAuthenticator().register(options)).expect(400);
    await save(victim, createAuthenticator().register({ ...options, challenge: 'A'.repeat(43) })).expect(400);
    // Tampoco sirve uno de ingreso, que cualquiera puede pedir.
    await save(victim, createAuthenticator().register({ ...options, ...(await loginOptions()) })).expect(400);
  });

  it('exige el origen correcto y verificar a la persona', async () => {
    const agent = await t.login(await t.addUser());
    for (const overrides of [{ origin: 'https://malicioso.cl' }, { rpId: 'malicioso.cl' }, { verified: false }]) {
      await save(agent, createAuthenticator().register(await optionsFor(agent), overrides)).expect(400);
    }
  });

  it('no permite registrar una passkey que ya tiene otra persona', async () => {
    const { device } = await setup();
    const other = await t.login(await t.addUser());
    await save(other, device.register(await optionsFor(other))).expect(409);
  });
});

describe('ingreso', () => {
  it('entra sin correo ni contraseña, y cuenta como dos factores', async () => {
    const { user, device } = await setup();
    const res = await loginWith(device.authenticate(await loginOptions())).expect(200);
    expect(decodeJwt(res.body.accessToken)).toMatchObject({ sub: user.id, amr: ['pop', 'mfa'] });
    expect(res.get('Set-Cookie')[0]).toContain('HttpOnly');
  });

  it('una firma capturada no se puede repetir', async () => {
    const { device } = await setup();
    const response = device.authenticate(await loginOptions());
    const results = await Promise.all([loginWith(response), loginWith(response), loginWith(response)]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 401, 401]);
    await loginWith(response).expect(401);
  });

  it('rechaza una firma hecha en un sitio falso', async () => {
    const { device } = await setup();
    await loginWith(device.authenticate(await loginOptions(), { origin: 'https://localhost.malicioso.cl' })).expect(401);
    await loginWith(device.authenticate(await loginOptions(), { rpId: 'malicioso.cl' })).expect(401);
  });

  it('rechaza otra clave, otra persona o un dispositivo que no verificó a nadie', async () => {
    const { device } = await setup();
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    await loginWith(device.authenticate(await loginOptions(), { privateKey })).expect(401);
    const other = await t.addUser();
    const userHandle = Buffer.from(other.id).toString('base64url');
    await loginWith(device.authenticate(await loginOptions(), { userHandle })).expect(401);
    await loginWith(device.authenticate(await loginOptions(), { verified: false })).expect(401);
    await loginWith(device.authenticate(await loginOptions())).expect(200);
  });

  it('detecta una llave clonada por el contador', async () => {
    const { device } = await setup();
    await loginWith(device.authenticate(await loginOptions(), { count: 50 })).expect(200);
    await loginWith(device.authenticate(await loginOptions(), { count: 49 })).expect(401);
  });

  it('un desafío vencido no sirve', async () => {
    const { device } = await setup();
    const options = await loginOptions();
    await t.root.run("UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'passkey_login'");
    await loginWith(device.authenticate(options)).expect(401);
  });

  it('funciona aunque alguien haya bloqueado la cuenta con contraseñas falsas', async () => {
    const { user, device } = await setup();
    const login = (password) => t.client().post('/v1/login').send({ email: user.email, password });
    for (let i = 0; i < 5; i++) await login('incorrecta').expect(401);
    await login(PASSWORD).expect(401);
    await loginWith(device.authenticate(await loginOptions())).expect(200);
  });
});

describe('eliminación', () => {
  const remove = (agent, id, body = { password: PASSWORD }) => agent.post(`/v1/me/passkeys/${id}/remove`).send(body);

  it('pide las credenciales y deja de servir para entrar', async () => {
    const { agent, device, user } = await setup();
    await remove(agent, device.id, { password: 'incorrecta' }).expect(400);
    await remove(agent, device.id).expect(204);
    await loginWith(device.authenticate(await loginOptions())).expect(401);
    expect((await t.emailsTo(user.email)).at(-1).subject).toBe('Eliminaste una passkey');
  });

  it('una passkey ajena responde como inexistente', async () => {
    const { device } = await setup();
    const attacker = await t.login(await t.addUser());
    await remove(attacker, device.id).expect(404);
    await loginWith(device.authenticate(await loginOptions())).expect(200);
  });
});
