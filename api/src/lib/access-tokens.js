import { randomUUID } from 'node:crypto';
import { errors, jwtVerify, SignJWT } from 'jose';
import { ALGORITHM } from './keys.js';

export const ACCESS_SECONDS = 5 * 60;

/** Tokens de acceso firmados y breves: otros servicios los verifican sin consultar a este. */
export const createAccessTokens = ({ keys, issuer, audience }) => ({
  async issue({ userId, sessionId, amr, authTime }) {
    const { kid, key } = await keys.signer();
    return new SignJWT({ sid: sessionId, amr, auth_time: Math.floor(authTime.getTime() / 1000) })
      .setProtectedHeader({ alg: ALGORITHM, kid, typ: 'at+jwt' })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject(userId)
      .setJti(randomUUID())
      .setIssuedAt()
      .setExpirationTime(`${ACCESS_SECONDS}s`)
      .sign(key);
  },

  /** Devuelve los datos del token, o null si no es válido. */
  async verify(token) {
    try {
      const { payload } = await jwtVerify(
        token,
        async ({ kid }) => {
          const key = await keys.verifier(kid);
          if (!key) throw new errors.JWKSNoMatchingKey();
          return key;
        },
        // El algoritmo lo fija el servidor, nunca la cabecera del token.
        { algorithms: [ALGORITHM], issuer, audience, typ: 'at+jwt' },
      );
      return payload;
    } catch (error) {
      if (error instanceof errors.JOSEError) return null;
      throw error;
    }
  },
});
