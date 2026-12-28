import { pino } from 'pino';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createDb } from './db.js';
import { createMail, createTransport } from './lib/mail.js';
import { cleanUp, every } from './lib/maintenance.js';
import { createBreachCheck } from './lib/passwords.js';
import { createVault } from './lib/vault.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const db = createDb(config.db, (error) => logger.error({ err: error }, 'se cortó una conexión a la base'));
const vault = createVault(config.encryptionKey);
const mail = createMail({
  db, vault, logger, from: config.mailFrom, appOrigin: config.appOrigin, transport: createTransport(config, logger),
});
const checkBreached = createBreachCheck({ enabled: config.breachCheck, logger });

const server = createApp({ db, vault, mail, checkBreached, config, logger }).listen(config.port, (error) => {
  if (error) throw error;
  logger.info({ port: config.port }, 'servidor iniciado');
});

const onError = (error) => logger.error({ err: error }, 'falló una tarea periódica');
const stopTasks = [every(2000, mail.flush, onError), every(3_600_000, () => cleanUp(db), onError)];

// Termina las solicitudes en curso antes de cerrar, para que un despliegue no las corte.
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.once(signal, () => {
    logger.info({ signal }, 'cerrando');
    setTimeout(() => process.exit(1), 10_000).unref();
    server.close(async () => {
      await Promise.all(stopTasks.map((stop) => stop()));
      await db.close();
      process.exit(0);
    });
  });
}
