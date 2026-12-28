import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import pg from 'pg';
import { createDb } from './db.js';
import { rotateKeys } from './lib/keys.js';

const DIRECTORY = join(import.meta.dirname, '../migrations');
// Número arbitrario: evita que dos despliegues migren al mismo tiempo.
const LOCK_ID = 7_240_115;

// Permisos de la cuenta de la aplicación: sin DDL, sin tocar las claves de firma, y el historial de
// seguridad solo se puede leer y agregar.
const GRANTS = {
  users: 'SELECT, INSERT, UPDATE',
  sessions: 'SELECT, INSERT, UPDATE, DELETE',
  refresh_tokens: 'SELECT, INSERT, UPDATE',
  totp_credentials: 'SELECT, INSERT, UPDATE, DELETE',
  passkeys: 'SELECT, INSERT, UPDATE, DELETE',
  recovery_codes: 'SELECT, INSERT, UPDATE, DELETE',
  one_time_tokens: 'SELECT, INSERT, UPDATE, DELETE',
  security_events: 'SELECT, INSERT',
  auth_attempts: 'SELECT, INSERT, UPDATE, DELETE',
  outbox: 'SELECT, INSERT, UPDATE, DELETE',
  signing_keys: 'SELECT',
  rate_limits: 'SELECT, INSERT, UPDATE, DELETE',
};

/**
 * Crea la base y la cuenta de la aplicación si faltan, aplica las migraciones pendientes y crea la
 * primera clave de firma. Usa una cuenta administradora distinta de la del servicio.
 */
export async function migrate({ admin, app, vault }) {
  await ensureDatabase(admin, app);
  const db = createDb({ ...admin, database: app.database });
  try {
    // Todo en una transacción: en PostgreSQL también se deshacen los cambios de tablas.
    return await db.transaction(async (tx) => {
      await tx.run('SELECT pg_advisory_xact_lock($1)', [LOCK_ID]);
      await tx.run(
        `CREATE TABLE IF NOT EXISTS schema_migrations (
           name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
      );
      const applied = new Set((await tx.many('SELECT name FROM schema_migrations')).map((r) => r.name));
      const pending = (await readdir(DIRECTORY)).filter((f) => f.endsWith('.sql') && !applied.has(f)).sort();
      for (const name of pending) {
        await tx.run(await readFile(join(DIRECTORY, name), 'utf8'));
        await tx.run('INSERT INTO schema_migrations (name) VALUES ($1)', [name]);
      }
      const user = pg.escapeIdentifier(app.user);
      for (const [table, privileges] of Object.entries(GRANTS)) {
        await tx.run(`GRANT ${privileges} ON ${table} TO ${user}`);
      }
      if (!(await tx.one('SELECT 1 FROM signing_keys LIMIT 1'))) await rotateKeys(tx, vault);
      return pending;
    });
  } finally {
    await db.close();
  }
}

async function ensureDatabase(admin, app) {
  const client = new pg.Client({ ...admin, database: 'postgres' });
  await client.connect();
  try {
    const exists = async (sql, value) => (await client.query(sql, [value])).rowCount > 0;
    if (!(await exists('SELECT 1 FROM pg_roles WHERE rolname = $1', app.user))) {
      await client.query(
        `CREATE ROLE ${pg.escapeIdentifier(app.user)} LOGIN PASSWORD ${pg.escapeLiteral(app.password)}`,
      );
    }
    if (!(await exists('SELECT 1 FROM pg_database WHERE datname = $1', app.database))) {
      await client.query(`CREATE DATABASE ${pg.escapeIdentifier(app.database)}`);
    }
  } finally {
    await client.end();
  }
}
