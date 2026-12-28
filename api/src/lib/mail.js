import { randomUUID } from 'node:crypto';
import nodemailer from 'nodemailer';

const MAX_ATTEMPTS = 8;

// El token va en el fragmento (#): no llega a los registros del servidor ni a la cabecera Referer.
const TEMPLATES = {
  registration: ({ origin, token }) => ({
    subject: 'Confirma tu correo',
    text: `Para crear tu cuenta, elige una contraseña aquí:\n\n${origin}/crear-cuenta#token=${token}\n\nEl enlace dura 1 hora. Si no lo pediste, ignora este correo.`,
  }),
  alreadyRegistered: ({ origin }) => ({
    subject: 'Ya tienes una cuenta',
    text: `Alguien intentó registrarse con este correo, que ya tiene una cuenta.\n\nSi fuiste tú, entra aquí: ${origin}/entrar\nSi olvidaste la contraseña, pide una nueva desde esa misma página.\n\nSi no fuiste tú, no hace falta hacer nada.`,
  }),
  passwordReset: ({ origin, token }) => ({
    subject: 'Cambia tu contraseña',
    text: `Elige una contraseña nueva aquí:\n\n${origin}/nueva-clave#token=${token}\n\nEl enlace dura 20 minutos. Si no lo pediste, ignora este correo: tu contraseña no ha cambiado.`,
  }),
  noAccount: ({ origin }) => ({
    subject: 'No encontramos una cuenta con este correo',
    text: `Alguien pidió cambiar la contraseña de una cuenta con este correo, pero no existe ninguna.\n\nSi fuiste tú, quizás usaste otro correo. También puedes crear una cuenta: ${origin}/registro\n\nSi no fuiste tú, ignora este correo.`,
  }),
  passwordChanged: ({ origin }) => ({
    subject: 'Tu contraseña cambió',
    text: `Se cambió la contraseña de tu cuenta y se cerraron las demás sesiones.\n\nSi no fuiste tú, recupera el acceso ahora: ${origin}/entrar`,
  }),
  newDevice: ({ origin, device, ip }) => ({
    subject: 'Nuevo inicio de sesión',
    text: `Se inició sesión desde un dispositivo que no conocíamos.\n\nDispositivo: ${device}\nDirección IP: ${ip}\n\nSi no fuiste tú, cierra esa sesión y cambia tu contraseña: ${origin}`,
  }),
  sessionStolen: ({ origin, device, ip }) => ({
    subject: 'Cerramos una sesión por seguridad',
    text: `Alguien usó una credencial de sesión que ya había sido reemplazada. Suele significar que la copiaron, así que cerramos esa sesión.\n\nÚltimo uso desde: ${device}\nDirección IP: ${ip}\n\nVuelve a entrar y cambia tu contraseña: ${origin}/entrar`,
  }),
  mfaEnabled: () => ({
    subject: 'Activaste la verificación en dos pasos',
    text: 'Desde ahora, para entrar se pedirá un código de tu aplicación. Guarda los códigos de recuperación en un lugar seguro.',
  }),
  passkeyAdded: ({ origin, name }) => ({
    subject: 'Agregaste una passkey',
    text: `Ahora puedes entrar a tu cuenta con la passkey "${name}".\n\nSi no fuiste tú, elimínala y cambia tu contraseña: ${origin}`,
  }),
  passkeyRemoved: ({ origin, name }) => ({
    subject: 'Eliminaste una passkey',
    text: `La passkey "${name}" ya no permite entrar a tu cuenta.\n\nSi no fuiste tú, cambia tu contraseña: ${origin}`,
  }),
  mfaDisabled: ({ origin }) => ({
    subject: 'Se desactivó la verificación en dos pasos',
    text: `Tu cuenta ahora solo está protegida por la contraseña.\n\nSi no fuiste tú, recupera el acceso ahora: ${origin}/entrar`,
  }),
};

/** Sin SMTP, en desarrollo, los correos se muestran en la consola. */
export function createTransport({ smtpUrl, env }, logger) {
  if (smtpUrl) return nodemailer.createTransport(smtpUrl);
  if (env === 'production') throw new Error('Falta SMTP_URL');
  return {
    sendMail: async ({ to, subject, text }) => logger.info(`Correo para ${to}: ${subject}\n${text}`),
  };
}

/**
 * Bandeja de salida: el correo se guarda en la misma transacción que lo origina y se envía después.
 * Así no se pierde si el servidor de correo falla, y la respuesta no tarda distinto según si la
 * cuenta existe.
 */
export function createMail({ db, vault, transport, logger, from, appOrigin }) {
  const context = (id) => `outbox:${id}`;

  async function sendNext() {
    // Al tomarlo se posterga: si el proceso muere a mitad del envío, otro lo reintenta.
    const row = await db.one(
      `UPDATE outbox SET attempts = attempts + 1, next_attempt_at = now() + interval '30 seconds' * 2 ^ attempts
        WHERE id = (SELECT id FROM outbox WHERE next_attempt_at <= now() AND attempts < ${MAX_ATTEMPTS}
                     ORDER BY next_attempt_at LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING id, payload, attempts`,
    );
    if (!row) return false;
    try {
      const { to, template, data } = JSON.parse(vault.decrypt(row.payload, context(row.id)));
      await transport.sendMail({ from, to, ...TEMPLATES[template]({ origin: appOrigin, ...data }) });
      await db.run('DELETE FROM outbox WHERE id = $1', [row.id]);
    } catch (error) {
      logger.warn({ err: error, attempts: row.attempts }, 'no se pudo enviar un correo');
    }
    return true;
  }

  return {
    async enqueue(tx, to, template, data = {}) {
      const id = randomUUID();
      const payload = vault.encrypt(JSON.stringify({ to, template, data }), context(id));
      await tx.run('INSERT INTO outbox (id, payload) VALUES ($1, $2)', [id, payload]);
    },
    async flush() {
      while (await sendNext());
    },
  };
}
