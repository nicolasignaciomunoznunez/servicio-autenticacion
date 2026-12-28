import pg from 'pg';

const wrap = (client) => ({
  many: async (sql, params) => (await client.query(sql, params)).rows,
  one: async (sql, params) => (await client.query(sql, params)).rows[0],
  /** Devuelve cuántas filas cambió, que es lo que decide las operaciones de un solo uso. */
  run: async (sql, params) => (await client.query(sql, params)).rowCount,
});

export function createDb(options, onError = () => {}) {
  const pool = new pg.Pool({ max: 10, connectionTimeoutMillis: 5000, statement_timeout: 10_000, ...options });
  // Sin este manejador, una conexión inactiva que se corta derriba el proceso.
  pool.on('error', onError);

  return {
    ...wrap(pool),
    async transaction(work) {
      const client = await pool.connect();
      let failure;
      try {
        await client.query('BEGIN');
        const result = await work(wrap(client));
        await client.query('COMMIT');
        return result;
      } catch (error) {
        // Si ni el ROLLBACK funciona, la conexión no vuelve al grupo.
        await client.query('ROLLBACK').catch((rollbackError) => (failure = rollbackError));
        throw error;
      } finally {
        client.release(failure);
      }
    },
    close: () => pool.end(),
  };
}
