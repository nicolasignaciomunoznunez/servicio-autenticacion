import { loadConfig } from '../src/config.js';
import { createVault } from '../src/lib/vault.js';

/** Configuración del servicio más las credenciales administradoras, que el servicio nunca recibe. */
export function loadScriptConfig() {
  // Los scripts no envían correos: no se les exige el servidor SMTP.
  const config = loadConfig({ SMTP_URL: 'smtp://sin-uso', ...process.env });
  const { DB_ADMIN_USER: user, DB_ADMIN_PASSWORD: password } = process.env;
  if (!user || password === undefined) throw new Error('Faltan DB_ADMIN_USER y DB_ADMIN_PASSWORD');
  return { config, admin: { ...config.db, user, password }, vault: createVault(config.encryptionKey) };
}
