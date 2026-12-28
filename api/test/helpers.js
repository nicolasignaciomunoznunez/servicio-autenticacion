import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { pino } from 'pino';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { createDb } from '../src/db.js';
import { createMail } from '../src/lib/mail.js';
import { hashPassword } from '../src/lib/passwords.js';
import { codeAt, currentStep } from '../src/lib/totp.js';
import { createVault } from '../src/lib/vault.js';
import { migrate } from '../src/migrate.js';

export const ORIGIN = 'http://localhost:5173';
export const PASSWORD = 'una-clave-de-prueba';
export const CHROME =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';
export const FIREFOX = 'Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0';

const passwordHash = await hashPassword(PASSWORD);
const logger = pino({ level: 'silent' });

/** Lee un secreto en base32, como lo haría la aplicación de códigos. */
const fromBase32 = (text) => {
  const bits = [...text].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
};

/** Código de la aplicación; `offset` adelanta intervalos, porque cada código sirve una sola vez. */
export const totp = (secret, offset = 0) => codeAt(fromBase32(secret), currentStep() + offset);

export const refreshCookie = (res) =>
  res.get('Set-Cookie')?.find((c) => c.startsWith('refresh='))?.split(';')[0];

/**
 * Levanta el servicio sobre una base propia, con la cuenta de permisos mínimos. Cada archivo de
 * pruebas usa la suya, así corren en paralelo sin pisarse.
 */
export async function startApp(env = {}, { checkBreached = async () => {} } = {}) {
  const suffix = randomBytes(5).toString('hex');
  const admin = {
    host: process.env.TEST_DB_HOST ?? '127.0.0.1',
    port: Number(process.env.TEST_DB_PORT ?? 5432),
    user: process.env.TEST_DB_ADMIN_USER ?? 'auth_admin',
    password: process.env.TEST_DB_ADMIN_PASSWORD ?? 'auth_admin_local',
  };
  const config = loadConfig({
    NODE_ENV: 'test',
    APP_ORIGIN: ORIGIN,
    DB_HOST: admin.host,
    DB_PORT: String(admin.port),
    DB_NAME: `auth_test_${suffix}`,
    DB_USER: `auth_${suffix}`,
    DB_PASSWORD: randomBytes(16).toString('hex'),
    ENCRYPTION_KEY: randomBytes(32).toString('hex'),
    LOGIN_RATE_LIMIT: '1000',
    // Las pruebas indican su dirección con X-Forwarded-For.
    TRUST_PROXY: '1',
    EMAIL_RATE_LIMIT: '1000',
    API_RATE_LIMIT: '100000',
    ...env,
  });
  const vault = createVault(config.encryptionKey);
  await migrate({ admin, app: config.db, vault });

  const db = createDb(config.db);
  // Conexión administradora: prepara escenarios que el servicio, por diseño, no puede crear.
  const root = createDb({ ...admin, database: config.db.database });
  const inbox = [];
  const transport = { sendMail: async (message) => void inbox.push(message) };
  const mail = createMail({ db, vault, transport, logger, from: config.mailFrom, appOrigin: config.appOrigin });
  const app = createApp({ db, vault, mail, checkBreached, config, logger });

  const client = (userAgent = CHROME) => request.agent(app).set('Origin', ORIGIN).set('User-Agent', userAgent);

  async function addUser() {
    const email = `persona-${randomBytes(4).toString('hex')}@ejemplo.cl`;
    const { id } = await root.one('INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id', [
      email, passwordHash,
    ]);
    return { id, email };
  }

  /** Inicia sesión y devuelve el cliente con su token de acceso y su cookie. */
  async function login(user, userAgent) {
    const agent = client(userAgent);
    const res = await agent.post('/v1/login').send({ email: user.email, password: PASSWORD }).expect(200);
    const token = res.body.accessToken;
    if (token) agent.set('Authorization', `Bearer ${token}`);
    return Object.assign(agent, { user, token, challenge: res.body.challenge, cookie: refreshCookie(res) });
  }

  /** Activa el segundo factor. El código de confirmación queda gastado: el siguiente es totp(secret, 1). */
  async function enableMfa(agent) {
    const { body } = await agent.post('/v1/me/mfa/totp').send({ password: PASSWORD }).expect(200);
    const res = await agent.post('/v1/me/mfa/totp/confirm').send({ code: totp(body.secret) }).expect(200);
    agent.set('Authorization', `Bearer ${res.body.accessToken}`);
    agent.cookie = refreshCookie(res);
    return { secret: body.secret, recoveryCodes: res.body.recoveryCodes };
  }

  async function emailsTo(email) {
    await mail.flush();
    return inbox.filter((m) => m.to === email);
  }
  const linkToken = async (email) => (await emailsTo(email)).at(-1).text.match(/#token=([\w-]{43})/)[1];

  const events = async (userId) =>
    (await root.many('SELECT type FROM security_events WHERE user_id = $1 ORDER BY id', [userId])).map((e) => e.type);

  async function stop() {
    await db.close();
    await root.close();
    const cleaner = new pg.Client({ ...admin, database: 'postgres' });
    await cleaner.connect();
    await cleaner.query(`DROP DATABASE ${config.db.database}`);
    await cleaner.query(`DROP ROLE ${config.db.user}`);
    await cleaner.end();
  }

  return {
    app, db, root, vault, config, mail, inbox, transport, client, addUser, login, enableMfa, emailsTo, linkToken, events, stop,
  };
}
