import { createHmac, timingSafeEqual } from 'node:crypto';

const PERIOD = 30;
const DIGITS = 6;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const currentStep = (now = Date.now()) => Math.floor(now / 1000 / PERIOD);

/** Código HOTP (RFC 4226) para un intervalo; con el intervalo del reloj es TOTP (RFC 6238). */
export function codeAt(secret, step, digits = DIGITS) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest.at(-1) & 0x0f;
  const number = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, '0');
}

/** Devuelve el intervalo al que pertenece el código, o null. Tolera un intervalo de desfase del reloj. */
export function matchStep(secret, code, now = Date.now()) {
  const step = currentStep(now);
  const given = Buffer.from(code);
  let match = null;
  for (const candidate of [step - 1, step, step + 1]) {
    const expected = Buffer.from(codeAt(secret, candidate));
    if (given.length === expected.length && timingSafeEqual(given, expected)) match = candidate;
  }
  return match;
}

export function base32(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += ALPHABET[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) output += ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function otpauthUri({ secret, account, issuer }) {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${base32(secret)}&issuer=${encodeURIComponent(issuer)}`;
}
