import { exportJWK, exportPKCS8, generateKeyPair, calculateJwkThumbprint, importJWK, importPKCS8 } from 'jose';

export const ALGORITHM = 'ES256';
const CACHE_MS = 30_000;
// Una clave reemplazada se sigue publicando este tiempo, de sobra para que venzan sus tokens.
const OVERLAP_MS = 60 * 60 * 1000;
// Debe superar lo que los demás servicios guardan el JWKS (ver Cache-Control en app.js).
const PUBLISH_AHEAD = '10 minutes';

const context = (kid) => `signing_keys:${kid}`;

/** Crea la primera clave o la siguiente. Con `revoke` descarta las anteriores de inmediato. */
export async function rotateKeys(tx, vault, { revoke = false } = {}) {
  const { publicKey, privateKey } = await generateKeyPair(ALGORITHM, { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk);
  if (revoke) await tx.run('DELETE FROM signing_keys');
  await tx.run(
    `INSERT INTO signing_keys (kid, public_jwk, private_key, active_from)
     VALUES ($1, $2, $3, CASE WHEN EXISTS (SELECT 1 FROM signing_keys)
                              THEN now() + interval '${PUBLISH_AHEAD}' ELSE now() END)`,
    [kid, publicJwk, vault.encrypt(await exportPKCS8(privateKey), context(kid))],
  );
  return kid;
}

export function createKeys({ db, vault }) {
  let cache;
  let cachedAt = 0;

  async function load() {
    if (cache && Date.now() - cachedAt < CACHE_MS) return cache;
    const now = Date.now();
    const rows = await db.many(
      `SELECT kid, public_jwk AS "publicJwk", private_key AS "privateKey", active_from AS "activeFrom"
         FROM signing_keys ORDER BY active_from DESC`,
    );
    const current = rows.find((row) => row.activeFrom <= now);
    if (!current) throw new Error('No hay claves de firma: ejecuta db:migrate');

    // Se publican las futuras, la actual y las reemplazadas hace poco.
    const published = rows.filter((_, i) => i === 0 || rows[i - 1].activeFrom > now - OVERLAP_MS);
    const pem = vault.decrypt(current.privateKey, context(current.kid)).toString();
    cache = {
      signer: { kid: current.kid, key: await importPKCS8(pem, ALGORITHM) },
      verifiers: new Map(
        await Promise.all(published.map(async (r) => [r.kid, await importJWK(r.publicJwk, ALGORITHM)])),
      ),
      jwks: { keys: published.map((r) => ({ ...r.publicJwk, kid: r.kid, alg: ALGORITHM, use: 'sig' })) },
    };
    cachedAt = now;
    return cache;
  }

  return {
    signer: async () => (await load()).signer,
    jwks: async () => (await load()).jwks,
    verifier: async (kid) => (await load()).verifiers.get(kid),
  };
}
