import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { z } from 'zod';
import { consumeOneTimeToken, issueOneTimeToken, oneTimeTokenPattern } from './one-time-tokens.js';

const TIMEOUT_MS = 5 * 60_000;
// EdDSA, ES256 y RS256, según el registro COSE.
const ALGORITHMS = [-8, -7, -257];

const encoded = z.string().regex(/^[\w-]+$/).max(8192);
const credential = (response) =>
  // El navegador agrega campos opcionales según su versión: se descartan los que no se usan.
  z.object({
    id: encoded.max(1366),
    rawId: encoded.max(1366),
    type: z.literal('public-key'),
    clientExtensionResults: z.object({}).default({}),
    response: z.object({ clientDataJSON: encoded, ...response }),
  });

export const registrationResponseSchema = credential({
  attestationObject: encoded,
  transports: z.array(z.string().regex(/^[a-z-]{1,20}$/)).max(8).default([]),
});
export const authenticationResponseSchema = credential({
  authenticatorData: encoded,
  signature: encoded,
  userHandle: encoded.nullish(),
});

const challengeBytes = (token) => new Uint8Array(Buffer.from(token, 'base64url'));

/**
 * Ingreso con WebAuthn. El dispositivo firma un desafío junto con el sitio donde está la persona, así
 * que una página falsa obtiene una firma que aquí no sirve.
 */
export function createPasskeys({ db, config, logger }) {
  const rpID = new URL(config.appOrigin).hostname;
  // Exigir huella, rostro o PIN convierte a la passkey en dos factores: algo que se tiene y algo más.
  const expected = { expectedOrigin: config.appOrigin, expectedRPID: rpID, requireUserVerification: true };

  /** El desafío se gasta al leerlo, aunque después la firma no sea válida. */
  const spendChallenge = (purpose, userId) => async (challenge) => {
    const token = oneTimeTokenPattern.test(challenge) && (await consumeOneTimeToken(db, purpose, challenge));
    return Boolean(token) && token.userId === userId;
  };

  /** La biblioteca lanza un error común para cualquier respuesta no válida. */
  async function attempt(verification) {
    try {
      const result = await verification;
      return result.verified ? result : null;
    } catch (error) {
      logger.warn({ err: error }, 'respuesta de passkey rechazada');
      return null;
    }
  }

  return {
    async registrationOptions(tx, user) {
      const existing = await tx.many('SELECT id, transports FROM passkeys WHERE user_id = $1', [user.id]);
      const token = await issueOneTimeToken(tx, 'passkey_registration', { userId: user.id });
      return generateRegistrationOptions({
        rpName: config.appName,
        rpID,
        userName: user.email,
        userID: new Uint8Array(Buffer.from(user.id)),
        challenge: challengeBytes(token),
        timeout: TIMEOUT_MS,
        // No interesa la marca del dispositivo, y pedirla identificaría a la persona.
        attestationType: 'none',
        excludeCredentials: existing,
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        supportedAlgorithmIDs: ALGORITHMS,
      });
    },

    /** Devuelve los datos de la passkey nueva, o null si la respuesta no es válida. */
    async verifyRegistration(userId, response) {
      const result = await attempt(
        verifyRegistrationResponse({
          response,
          ...expected,
          expectedChallenge: spendChallenge('passkey_registration', userId),
          supportedAlgorithmIDs: ALGORITHMS,
        }),
      );
      if (!result) return null;
      const { credential: created, credentialBackedUp } = result.registrationInfo;
      return {
        id: created.id,
        publicKey: Buffer.from(created.publicKey),
        counter: created.counter,
        transports: response.response.transports,
        synced: credentialBackedUp,
      };
    },

    async authenticationOptions() {
      const token = await issueOneTimeToken(db, 'passkey_login', {});
      // Sin lista de passkeys: el dispositivo ofrece las suyas y no hace falta pedir el correo.
      return generateAuthenticationOptions({
        rpID, challenge: challengeBytes(token), timeout: TIMEOUT_MS, userVerification: 'required',
      });
    },

    /** Devuelve `{ userId }` si la firma es válida; si no, null. */
    async verifyAuthentication(response) {
      const passkey = await db.one(
        'SELECT user_id AS "userId", public_key AS "publicKey", counter, transports FROM passkeys WHERE id = $1',
        [response.id],
      );
      if (!passkey) return null;
      const { userHandle } = response.response;
      if (userHandle && Buffer.from(userHandle, 'base64url').toString() !== passkey.userId) return null;

      const result = await attempt(
        verifyAuthenticationResponse({
          response,
          ...expected,
          expectedChallenge: spendChallenge('passkey_login', null),
          credential: {
            id: response.id,
            publicKey: new Uint8Array(passkey.publicKey),
            // Si el contador retrocede, la llave fue clonada y la biblioteca rechaza la firma.
            counter: Number(passkey.counter),
            transports: passkey.transports,
          },
        }),
      );
      if (!result) return null;
      const { newCounter, credentialBackedUp } = result.authenticationInfo;
      // La condición repite la revisión del contador, por si llegan dos firmas a la vez.
      const updated = await db.run(
        `UPDATE passkeys SET counter = $2, synced = $3, last_used_at = now()
          WHERE id = $1 AND (counter < $2 OR (counter = 0 AND $2 = 0))`,
        [response.id, newCounter, credentialBackedUp],
      );
      return updated ? { userId: passkey.userId } : null;
    },
  };
}
