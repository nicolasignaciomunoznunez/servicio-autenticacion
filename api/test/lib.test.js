import { createHash, randomBytes } from 'node:crypto';
import { pino } from 'pino';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config.js';
import { describeDevice } from '../src/lib/device.js';
import { createBreachCheck } from '../src/lib/passwords.js';
import { base32, codeAt, matchStep } from '../src/lib/totp.js';
import { createVault } from '../src/lib/vault.js';
import { CHROME, FIREFOX } from './helpers.js';

describe('TOTP', () => {
  const secret = Buffer.from('12345678901234567890');

  it.each([
    [59, '94287082'],
    [1111111109, '07081804'],
    [1111111111, '14050471'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ])('cumple el vector del RFC 6238 para el segundo %i', (seconds, code) => {
    expect(codeAt(secret, Math.floor(seconds / 30), 8)).toBe(code);
  });

  it('acepta un intervalo de desfase, no dos', () => {
    const now = 1_700_000_000_000;
    const step = Math.floor(now / 30_000);
    expect(matchStep(secret, codeAt(secret, step - 1), now)).toBe(step - 1);
    expect(matchStep(secret, codeAt(secret, step + 1), now)).toBe(step + 1);
    expect(matchStep(secret, codeAt(secret, step - 2), now)).toBeNull();
    expect(matchStep(secret, codeAt(secret, step + 2), now)).toBeNull();
  });

  it.each([['f', 'MY'], ['fo', 'MZXQ'], ['foo', 'MZXW6'], ['foob', 'MZXW6YQ'], ['fooba', 'MZXW6YTB'], ['foobar', 'MZXW6YTBOI']])(
    'codifica %s en base32 (RFC 4648)',
    (text, encoded) => expect(base32(Buffer.from(text))).toBe(encoded),
  );
});

describe('cifrado', () => {
  const vault = createVault(randomBytes(32));

  it('recupera lo cifrado y no repite resultados', () => {
    const sealed = vault.encrypt('secreto', 'fila:1');
    expect(vault.decrypt(sealed, 'fila:1').toString()).toBe('secreto');
    expect(vault.encrypt('secreto', 'fila:1')).not.toEqual(sealed);
  });

  it('rechaza datos alterados, de otra fila o con otra clave', () => {
    const sealed = vault.encrypt('secreto', 'fila:1');
    const altered = Buffer.from(sealed);
    altered[altered.length - 1] ^= 1;
    expect(() => vault.decrypt(altered, 'fila:1')).toThrow();
    expect(() => vault.decrypt(sealed, 'fila:2')).toThrow();
    expect(() => createVault(randomBytes(32)).decrypt(sealed, 'fila:1')).toThrow();
  });
});

describe('contraseñas filtradas', () => {
  const logger = pino({ level: 'silent' });
  const digest = createHash('sha1').update('contraseña-filtrada').digest('hex').toUpperCase();
  const check = (body, ok = true) => {
    const fetch = vi.fn(async () => ({ ok, status: ok ? 200 : 503, text: async () => body }));
    return { fetch, run: createBreachCheck({ enabled: true, logger, fetch }) };
  };

  it('rechaza una filtrada y solo envía el prefijo', async () => {
    const { fetch, run } = check(`${'0'.repeat(35)}:3\r\n${digest.slice(5)}:42`);
    await expect(run('contraseña-filtrada')).rejects.toMatchObject({ status: 400 });
    expect(fetch.mock.calls[0][0]).toBe(`https://api.pwnedpasswords.com/range/${digest.slice(0, 5)}`);
  });

  it('ignora el relleno y no bloquea si el servicio falla', async () => {
    await check(`${digest.slice(5)}:0`).run('contraseña-filtrada');
    await check('', false).run('contraseña-filtrada');
  });
});

describe('configuración', () => {
  const valid = { DB_PASSWORD: 'x', ENCRYPTION_KEY: 'a'.repeat(64) };

  it('en producción exige SMTP y activa las protecciones', () => {
    expect(() => loadConfig({ ...valid, NODE_ENV: 'production' })).toThrow('SMTP_URL');
    const config = loadConfig({ ...valid, NODE_ENV: 'production', SMTP_URL: 'smtp://correo' });
    expect(config).toMatchObject({ cookieSecure: true, breachCheck: true, db: { ssl: { rejectUnauthorized: true } } });
  });

  it('no arranca con una clave débil', () => {
    expect(() => loadConfig({ ...valid, ENCRYPTION_KEY: 'corta' })).toThrow('ENCRYPTION_KEY');
  });
});

it('describe el dispositivo', () => {
  expect(describeDevice(CHROME)).toBe('Chrome en Windows');
  expect(describeDevice(FIREFOX)).toBe('Firefox en Linux');
  expect(describeDevice('curl/8')).toBe('Dispositivo desconocido');
});
