import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from 'node:crypto';

const IV_BYTES = 12;
const TAG_BYTES = 16;

export const newToken = () => randomBytes(32).toString('base64url');

/** Para valores aleatorios de 256 bits: no hace falta un hash lento, no se pueden adivinar. */
export const hashToken = (token) => createHash('sha256').update(token).digest();

/**
 * Cifra con AES-256-GCM lo que el servicio necesita volver a leer. El contexto (tabla y dueño) queda
 * autenticado: un secreto copiado a la fila de otra persona no se puede descifrar.
 */
export function createVault(masterKey) {
  const derive = (purpose) => Buffer.from(hkdfSync('sha256', masterKey, '', purpose, 32));
  const encryptionKey = derive('cifrado');
  const macKey = derive('codigos-de-recuperacion');

  return {
    encrypt(plaintext, context) {
      const iv = randomBytes(IV_BYTES);
      const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv).setAAD(Buffer.from(context));
      const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), data]);
    },
    decrypt(sealed, context) {
      const iv = sealed.subarray(0, IV_BYTES);
      const tag = sealed.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
      const decipher = createDecipheriv('aes-256-gcm', encryptionKey, iv, { authTagLength: TAG_BYTES })
        .setAAD(Buffer.from(context))
        .setAuthTag(tag);
      return Buffer.concat([decipher.update(sealed.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]);
    },
    /** Con clave, porque un código de 50 bits sí se podría adivinar a partir de un hash filtrado. */
    mac: (value) => createHmac('sha256', macKey).update(value).digest(),
  };
}
