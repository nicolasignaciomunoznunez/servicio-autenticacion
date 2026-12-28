import { createLocalJWKSet, exportSPKI, importJWK, jwtVerify, SignJWT, UnsecuredJWT } from 'jose';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createKeys, rotateKeys } from '../src/lib/keys.js';
import { cleanUp } from '../src/lib/maintenance.js';
import { ORIGIN, startApp } from './helpers.js';

let t;
beforeAll(async () => (t = await startApp({ EMAIL_RATE_LIMIT: '2' })));
afterAll(() => t.stop());

const jwks = async () => (await request(t.app).get('/.well-known/jwks.json').expect(200)).body;
const me = (token) => t.client().get('/v1/me').set('Authorization', `Bearer ${token}`);

describe('tokens de acceso', () => {
  it('otro servicio los verifica solo con las claves públicas', async () => {
    const agent = await t.login(await t.addUser());
    const keys = await jwks();
    expect(keys.keys.every((k) => k.d === undefined)).toBe(true);
    const { payload } = await jwtVerify(agent.token, createLocalJWKSet(keys), {
      issuer: 'http://localhost:4000', audience: 'mis-servicios', typ: 'at+jwt', algorithms: ['ES256'],
    });
    expect(payload).toMatchObject({ sub: agent.user.id, amr: ['pwd'] });
    expect(payload.exp - payload.iat).toBe(300);
  });

  it('rechaza tokens falsificados', async () => {
    const agent = await t.login(await t.addUser());
    const { payload, protectedHeader } = await jwtVerify(agent.token, createLocalJWKSet(await jwks()));
    const [head, , signature] = agent.token.split('.');
    const body = Buffer.from(JSON.stringify({ ...payload, sub: crypto.randomUUID() })).toString('base64url');
    await me(`${head}.${body}.${signature}`).expect(401);

    // Sin firma.
    await me(new UnsecuredJWT(payload).encode()).expect(401);

    // Confusión de algoritmos: la clave pública usada como secreto HMAC.
    const pem = await exportSPKI(await importJWK((await jwks()).keys[0], 'ES256', { extractable: true }));
    const confused = await new SignJWT(payload)
      .setProtectedHeader({ ...protectedHeader, alg: 'HS256' })
      .sign(new TextEncoder().encode(pem));
    await me(confused).expect(401);

    await me(agent.token).expect(200);
  });

  it('rechaza un token firmado por el servicio pero vencido o para otra audiencia', async () => {
    const agent = await t.login(await t.addUser());
    const { payload } = await jwtVerify(agent.token, createLocalJWKSet(await jwks()));
    const { kid, key } = await createKeys({ db: t.db, vault: t.vault }).signer();
    const sign = (claims) =>
      new SignJWT({ ...payload, ...claims }).setProtectedHeader({ alg: 'ES256', kid, typ: 'at+jwt' }).sign(key);
    await me(await sign({})).expect(200);
    await me(await sign({ aud: 'otra' })).expect(401);
    await me(await sign({ exp: payload.iat - 10 })).expect(401);
  });
});

describe('rotación de claves', () => {
  // Cada instancia guarda las claves unos segundos; una nueva las lee de inmediato.
  const freshKeys = () => createKeys({ db: t.db, vault: t.vault });
  const age = (kid, interval) =>
    t.root.run('UPDATE signing_keys SET active_from = active_from - $2::interval WHERE kid = $1', [kid, interval]);
  const published = async () => (await freshKeys().jwks()).keys.map((k) => k.kid);

  it('publica la clave nueva antes de usarla y retira la anterior después', async () => {
    const { kid: old } = await freshKeys().signer();
    await age(old, '1 day');
    const next = await t.root.transaction((tx) => rotateKeys(tx, t.vault));
    expect((await freshKeys().signer()).kid).toBe(old);
    expect(await published()).toEqual([next, old]);

    await age(next, '11 minutes');
    expect((await freshKeys().signer()).kid).toBe(next);
    expect(await published()).toEqual([next, old]);

    await age(next, '2 hours');
    expect(await published()).toEqual([next]);
  });

  it('ante una filtración elimina las anteriores', async () => {
    const kid = await t.root.transaction((tx) => rotateKeys(tx, t.vault, { revoke: true }));
    expect(await published()).toEqual([kid]);
    expect((await freshKeys().signer()).kid).toBe(kid);
  });
});

describe('defensas HTTP', () => {
  it('rechaza escrituras desde otro origen y no le permite leer', async () => {
    const res = await request(t.app).post('/v1/token/refresh').set('Origin', 'https://malicioso.cl').expect(403);
    expect(res.get('Access-Control-Allow-Origin')).toBeUndefined();
    await request(t.app).post('/v1/logout').set('Sec-Fetch-Site', 'cross-site').expect(403);
  });

  it('responde la consulta previa de CORS solo a la aplicación', async () => {
    const res = await request(t.app).options('/v1/me').set('Origin', ORIGIN).expect(204);
    expect(res.get('Access-Control-Allow-Origin')).toBe(ORIGIN);
    expect(res.get('Access-Control-Allow-Credentials')).toBe('true');
  });

  it('limita los correos por destinatario, sin que un tercero deje al dueño sin recuperación', async () => {
    const ask = (ip = '198.51.100.7') =>
      t.client().post('/v1/password/forgot').set('X-Forwarded-For', ip).send({ email: 'victima@ejemplo.cl' });
    await ask().expect(202);
    await ask().expect(202);
    const res = await ask().expect(429);
    expect(res.body.error.code).toBe('rate_limited');
    await ask('203.0.113.1').expect(202);
    // El total por correo también tiene tope: cuatro veces el de cada dirección.
    const results = [];
    for (let i = 0; i < 8; i++) results.push((await ask(`192.0.2.${i}`)).status);
    expect(results).toContain(429);
  });

  it('rechaza campos no declarados y contenido mal formado', async () => {
    await t.client().post('/v1/login').send({ email: 'a@b.cl', password: 'x', admin: true }).expect(400);
    await t.client().post('/v1/login').set('Content-Type', 'application/json').send('{').expect(400);
    await t.client().get('/v1/nada').expect(404);
  });
});

describe('base de datos', () => {
  it('la cuenta del servicio no puede alterar el historial ni las claves', async () => {
    for (const sql of [
      'UPDATE security_events SET type = type',
      'DELETE FROM security_events',
      'DELETE FROM signing_keys',
      'UPDATE signing_keys SET active_from = now()',
      'CREATE TABLE intrusa (id int)',
      'DROP TABLE users',
    ]) {
      await expect(t.db.run(sql), sql).rejects.toMatchObject({ code: '42501' });
    }
  });

  it('la limpieza conserva lo vigente', async () => {
    const agent = await t.login(await t.addUser());
    const old = await t.login(await t.addUser());
    await t.root.run("UPDATE sessions SET expires_at = now() - interval '91 days' WHERE user_id = $1", [old.user.id]);
    await cleanUp(t.db);
    await agent.get('/v1/me').expect(200);
    expect(await t.root.one('SELECT 1 FROM sessions WHERE user_id = $1', [old.user.id])).toBeUndefined();
  });
});

describe('bandeja de salida', () => {
  it('cifra el contenido y reintenta si el servidor de correo falla', async () => {
    const email = 'reintento@ejemplo.cl';
    await t.mail.flush();
    await t.client().post('/v1/registration').send({ email }).expect(202);
    const { payload } = await t.root.one('SELECT payload FROM outbox');
    expect(payload.toString('latin1')).not.toContain(email);

    const { sendMail } = t.transport;
    t.transport.sendMail = async () => {
      throw new Error('servidor caído');
    };
    await t.mail.flush();
    t.transport.sendMail = sendMail;
    expect(await t.emailsTo(email)).toHaveLength(0);

    await t.root.run('UPDATE outbox SET next_attempt_at = now()');
    expect(await t.emailsTo(email)).toHaveLength(1);
    expect(await t.root.one('SELECT 1 FROM outbox')).toBeUndefined();
  });
});
