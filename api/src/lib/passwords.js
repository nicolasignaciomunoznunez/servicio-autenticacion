import { createHash, randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import { z } from 'zod';
import { badRequest } from './errors.js';

// Parámetros mínimos recomendados por OWASP para Argon2id (19 MiB, 2 iteraciones, 1 hilo).
const OPTIONS = { type: argon2.argon2id, memoryCost: 19_456, timeCost: 2, parallelism: 1 };

// Se verifica contra este hash cuando la cuenta no existe, para que la respuesta tarde lo mismo.
const DUMMY_HASH = await argon2.hash(randomBytes(32), OPTIONS);

export const hashPassword = (password) => argon2.hash(password, OPTIONS);

export async function verifyPassword(hash, password) {
  const matches = await argon2.verify(hash ?? DUMMY_HASH, password);
  return hash ? matches : false;
}

/** NIST SP 800-63B: importa el largo, no obligar a mezclar símbolos. */
export const newPasswordSchema = z
  .string()
  .min(12, 'Usa al menos 12 caracteres')
  .max(128, 'Usa como máximo 128 caracteres')
  .refine((v) => new Set(v).size >= 5, 'Usa una contraseña menos repetitiva');

/**
 * Rechaza contraseñas ya filtradas. Solo salen del servidor los primeros 5 caracteres del SHA-1,
 * que comparten cientos de contraseñas. Si la consulta falla, no impide registrarse.
 */
export function createBreachCheck({ enabled, logger, fetch = globalThis.fetch }) {
  return async (password) => {
    if (!enabled) return;
    const digest = createHash('sha1').update(password).digest('hex').toUpperCase();
    let body;
    try {
      const res = await fetch(`https://api.pwnedpasswords.com/range/${digest.slice(0, 5)}`, {
        headers: { 'Add-Padding': 'true' },
        signal: AbortSignal.timeout(2000),
      });
      if (!res.ok) throw new Error(`respuesta ${res.status}`);
      body = await res.text();
    } catch (error) {
      logger.warn({ err: error }, 'no se pudo comprobar si la contraseña está filtrada');
      return;
    }
    // El relleno que agrega el servicio viene con cuenta 0.
    const leaked = body.split(/\r?\n/).some((line) => {
      const [suffix, count] = line.split(':');
      return suffix === digest.slice(5) && Number(count) > 0;
    });
    if (leaked) {
      throw badRequest('Esa contraseña aparece en filtraciones conocidas. Elige otra.', [
        { field: 'password', message: 'Aparece en filtraciones conocidas' },
      ]);
    }
  };
}
