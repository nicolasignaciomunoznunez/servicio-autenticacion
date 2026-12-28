import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import { ORIGIN } from './helpers.js';

const sha256 = (data) => createHash('sha256').update(data).digest();
const b64 = (data) => Buffer.from(data).toString('base64url');
const FLAGS = { present: 0x01, verified: 0x04, attested: 0x40 };

/** Dispositivo simulado: firma como uno real, y deja alterar cada dato para probar ataques. */
export function createAuthenticator() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const id = randomBytes(16);
  let counter = 0;
  let userHandle;

  const clientData = (type, { challenge, origin = ORIGIN }) =>
    Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  const authData = ({ rpId = 'localhost', verified = true, count = ++counter }, attested) => {
    const head = Buffer.alloc(5);
    head[0] = FLAGS.present | (verified ? FLAGS.verified : 0) | (attested ? FLAGS.attested : 0);
    head.writeUInt32BE(count, 1);
    return Buffer.concat([sha256(rpId), head, attested ?? Buffer.alloc(0)]);
  };
  const credential = (response) => ({
    id: b64(id), rawId: b64(id), type: 'public-key', clientExtensionResults: {}, response,
  });

  return {
    id: b64(id),
    register(options, overrides = {}) {
      userHandle = options.user.id;
      const coseKey = isoCBOR.encode(
        new Map([[1, 2], [3, -7], [-1, 1], [-2, new Uint8Array(Buffer.from(x, 'base64url'))], [-3, new Uint8Array(Buffer.from(y, 'base64url'))]]),
      );
      const attested = Buffer.concat([Buffer.alloc(16), Buffer.from([0, id.length]), id, coseKey]);
      const attestationObject = isoCBOR.encode(
        new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData(overrides, attested))]]),
      );
      return credential({
        clientDataJSON: b64(clientData('webauthn.create', { challenge: options.challenge, ...overrides })),
        attestationObject: b64(attestationObject),
        transports: ['internal'],
      });
    },
    authenticate(options, overrides = {}) {
      const data = clientData('webauthn.get', { challenge: options.challenge, ...overrides });
      const authenticatorData = authData(overrides);
      const signature = sign('sha256', Buffer.concat([authenticatorData, sha256(data)]), overrides.privateKey ?? privateKey);
      return credential({
        clientDataJSON: b64(data),
        authenticatorData: b64(authenticatorData),
        signature: b64(signature),
        userHandle: overrides.userHandle ?? userHandle,
      });
    },
  };
}
