import { createDb } from '../src/db.js';
import { rotateKeys } from '../src/lib/keys.js';
import { loadScriptConfig } from './env.js';

// --revocar descarta las claves anteriores ahora mismo. Es para cuando una clave se filtró: los
// tokens de acceso vigentes dejan de servir y cada cliente renueva el suyo.
const revoke = process.argv.includes('--revocar');
const { admin, vault } = loadScriptConfig();
const db = createDb(admin);
try {
  const kid = await db.transaction((tx) => rotateKeys(tx, vault, { revoke }));
  console.log(`Clave nueva: ${kid}\n${revoke ? 'Las anteriores se eliminaron.' : 'Se empezará a usar en 10 minutos.'}`);
} finally {
  await db.close();
}
